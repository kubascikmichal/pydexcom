"""Poll the Dexcom Share (patient) API and store CGM readings in the `dexcom`
schema of the PostgreSQL database set by DB_NAME (e.g. dexcom_db).

Same approach as libre_db_data_uploading.py / carelink_db_data_uploading.py:
one Dexcom patient account per JSON file in USER_FILES, polled in a loop; every
poll re-reads the last 24h (maxCount 288) and inserts with ON CONFLICT DO
NOTHING, so readings missed while the uploader was down get backfilled once it
catches up.

Uses pydexcom, which logs in as the *patient* (sensor wearer), not a follower.

Account file format (users/<name>.json) - supply username OR account_id:
    {
        "name": "Michal",
        "username": "michal.kubascik26799@gmail.com",
        "password": "...",
        "region": "ous"
    }
    # or, with the account id (UUID) instead of a username:
    {
        "name": "Michal",
        "account_id": "12345678-90ab-cdef-1234-567890abcdef",
        "password": "...",
        "region": "ous"
    }

Without USER_FILES, a single account is read from DEXCOM_USERNAME (or
DEXCOM_ACCOUNT_ID), DEXCOM_PASSWORD and DEXCOM_REGION.

Lockout note: Dexcom locks an account after repeated failed logins. pydexcom
raises AccountError on bad credentials; this uploader then stops retrying that
account and warns, rather than hammering the login endpoint.
"""

import json
import logging as log
import os
import time
from pathlib import Path

import psycopg
from dotenv import load_dotenv

from pydexcom import Dexcom
from pydexcom.errors import AccountError, DexcomError

from create_dexcom_schema import connection_options

FORMAT = "[%(asctime)s:%(levelname)s] %(message)s"
log.basicConfig(format=FORMAT, datefmt="%Y-%m-%d %H:%M:%S", level=log.INFO)

DEFAULT_REGION = "ous"

# Dexcom produces one reading every 5 minutes; the 24h window + dedup means we
# never miss anything, so polling every 5 minutes matches the data cadence.
DEFAULT_POLL_INTERVAL = 300

# A full day of readings at 1 per 5 minutes.
MINUTES = 1440
MAX_COUNT = 288

# After this many consecutive failures for one account, warn (and repeat the
# warning every this many) that its credentials or region need attention.
FAILURE_WARNING_THRESHOLD = 5


# --------------------------------------------------------------- database ---

def upsert_user(conn, account_id, name, region):
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO dexcom.app_user (account_id, name, region)
            VALUES (%s, %s, %s)
            ON CONFLICT (account_id) DO UPDATE SET
                name = EXCLUDED.name,
                region = EXCLUDED.region
            RETURNING id
            """,
            (account_id, name, region),
        )
        return cur.fetchone()[0]


def insert_readings(conn, user_id, readings):
    rows = [
        (
            user_id,
            reading.datetime,       # tz-aware; psycopg stores it as UTC
            reading.value,          # mg/dL
            reading.trend_direction,
            reading.trend_arrow,
        )
        for reading in readings
    ]
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO dexcom.cgm_reading
                (user_id, reading_time, glucose_mg_dl, trend, trend_arrow)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (user_id, reading_time) DO NOTHING
            """,
            rows,
        )
    return len(rows)


def save_readings(conn, account_id, name, region, readings):
    """Store one poll's worth of readings for one account in one transaction."""
    try:
        user_id = upsert_user(conn, account_id, name, region)
        count = insert_readings(conn, user_id, readings)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return user_id, count


# --------------------------------------------------------------- accounts ---

def load_accounts():
    user_files = os.getenv("USER_FILES")
    if user_files:
        accounts = []
        for file in sorted(Path(user_files).glob("*.json")):
            with open(file) as handle:
                accounts.append((file.name, json.load(handle)))
        return accounts

    account = {
        "name": os.getenv("DEXCOM_NAME"),
        "username": os.getenv("DEXCOM_USERNAME"),
        "account_id": os.getenv("DEXCOM_ACCOUNT_ID"),
        "password": os.environ["DEXCOM_PASSWORD"],
        "region": os.getenv("DEXCOM_REGION", DEFAULT_REGION),
    }
    return [("env", account)]


def make_client(account):
    """Create a pydexcom client, which logs in immediately."""
    region = account.get("region", DEFAULT_REGION)
    if account.get("account_id"):
        return Dexcom(
            account_id=account["account_id"],
            password=account["password"],
            region=region,
        )
    return Dexcom(
        username=account["username"],
        password=account["password"],
        region=region,
    )


def poll_account(conn, account, client):
    """Fetch the last 24h for one account and store it."""
    readings = client.get_glucose_readings(minutes=MINUTES, max_count=MAX_COUNT)
    account_id = client.account_id
    region = account.get("region", DEFAULT_REGION)
    name = account.get("name")
    user_id, count = save_readings(conn, account_id, name, region, readings)
    log.info(
        "Saved %d readings for %s (user_id=%s)",
        count, name or account_id, user_id,
    )


# ------------------------------------------------------------------- main ---

def main():
    load_dotenv()
    poll_interval = int(os.getenv("POLL_INTERVAL_SECONDS", str(DEFAULT_POLL_INTERVAL)))

    accounts = load_accounts()
    log.info("Loaded %d Dexcom account(s): %s",
             len(accounts), [name for name, _ in accounts])

    conn = psycopg.connect(**connection_options())
    log.info("Connected to the database, server time %s",
             conn.execute("SELECT NOW()").fetchone()[0])
    conn.commit()

    clients = {}            # name -> pydexcom client (built lazily)
    failure_counts = {}     # name -> consecutive failures
    locked = set()          # names whose credentials Dexcom rejected

    while True:
        for index, (name, account) in enumerate(accounts):
            if name in locked:
                continue
            try:
                if name not in clients:
                    clients[name] = make_client(account)
                poll_account(conn, account, clients[name])
                failure_counts[name] = 0
            except psycopg.OperationalError as error:
                log.error("Database connection error while processing %s: %s", name, error)
                clients.pop(name, None)
                try:
                    conn.close()
                except Exception:
                    pass
                try:
                    conn = psycopg.connect(**connection_options())
                    log.info("Reconnected to the database")
                except Exception as reconnect_error:
                    log.error("Failed to reconnect to the database: %s", reconnect_error)
            except AccountError as error:
                # Bad credentials: do NOT keep retrying, to avoid locking the
                # Dexcom account. Stop this account until the uploader restarts.
                log.error("Authentication failed for %s: %s - "
                          "not retrying (check credentials/region in the JSON file)",
                          name, error)
                clients.pop(name, None)
                locked.add(name)
            except DexcomError as error:
                # Session/argument/server errors: drop the client so the next
                # cycle logs in again, and count the failure.
                clients.pop(name, None)
                failures = failure_counts.get(name, 0) + 1
                failure_counts[name] = failures
                log.error("Dexcom error while processing %s: %s", name, error)
                if failures % FAILURE_WARNING_THRESHOLD == 0:
                    log.warning("%s failed %d consecutive times - "
                                "check the region, Share settings or Dexcom status",
                                name, failures)
            except Exception as error:
                clients.pop(name, None)
                failures = failure_counts.get(name, 0) + 1
                failure_counts[name] = failures
                log.error("Unexpected error while processing %s: %s", name, error)

            # Space out requests for different accounts from the same IP.
            if index + 1 < len(accounts):
                time.sleep(5)

        if len(locked) == len(accounts):
            log.error("All accounts stopped on authentication errors - exiting")
            return

        time.sleep(poll_interval)


if __name__ == "__main__":
    main()
