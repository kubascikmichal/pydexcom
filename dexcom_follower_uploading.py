"""Poll the Dexcom *follower* (Subscriber / Follow app) API and store CGM
readings in the `dexcom` schema of the PostgreSQL database set by DB_NAME.

Same approach as libre_db_data_uploading.py: one follower account per JSON file
in USER_FILES, polled in a loop; every poll re-reads a 24h window per followed
patient (subscription) and inserts with ON CONFLICT DO NOTHING, so readings
missed while the uploader was down get backfilled.

This uploader reads data *as a follower*, so it stores no patient passwords and
one follower account covers several patients at once - the design we want.

PREREQUISITE (not yet satisfied in this repo): a follower account needs the
Dexcom Follow app's real subscriber account id. It cannot be derived from the
username/password; capture it from the app once, following
FOLLOWER_ACCID_CAPTURE.md, and put it in each account file as "accid".

Account file format (users/<name>.json):
    {
        "name": "home-follower",
        "region": "ous",
        "accid": "<subscriber account id UUID from the Follow app>",
        "password": "<subscriber password from the Follow app token>",
        "device_key": "<optional UUID; generated and reused if omitted>"
    }

Without USER_FILES, a single account is read from DEXCOM_FOLLOWER_ACCID,
DEXCOM_FOLLOWER_PASSWORD, DEXCOM_FOLLOWER_DEVICE_KEY and DEXCOM_REGION.

Status: the request signing is verified (device-key registration works). The
ReadSubscriber2 / ReadEvents response parsing in dexcom_follower.py is defensive
and unverified against a live subscriber response - watch the first run's logs
and adjust field names there if needed.
"""

import json
import logging as log
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from dotenv import load_dotenv

from create_dexcom_schema import connection_options
from dexcom_follower import DexcomFollower, DexcomFollowerError

FORMAT = "[%(asctime)s:%(levelname)s] %(message)s"
log.basicConfig(format=FORMAT, datefmt="%Y-%m-%d %H:%M:%S", level=log.INFO)

DEFAULT_REGION = "ous"
DEFAULT_POLL_INTERVAL = 300  # seconds; Dexcom produces one reading per 5 min
BACKFILL_HOURS = 24          # re-read this much history each poll

# Consecutive failures for one account before warning (and the repeat interval).
FAILURE_WARNING_THRESHOLD = 5


# --------------------------------------------------------------- database ---

def upsert_user(conn, subscription):
    """Insert/refresh the app_user row for one followed patient (subscription)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO dexcom.app_user
                (patient_id, account_id, first_name, last_name, region)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (patient_id) DO UPDATE SET
                account_id = COALESCE(EXCLUDED.account_id, dexcom.app_user.account_id),
                first_name = COALESCE(EXCLUDED.first_name, dexcom.app_user.first_name),
                last_name = COALESCE(EXCLUDED.last_name, dexcom.app_user.last_name),
                region = EXCLUDED.region
            RETURNING id
            """,
            (
                subscription["subscription_id"],
                subscription.get("account_id"),
                subscription.get("first_name"),
                subscription.get("last_name"),
                subscription.get("region"),
            ),
        )
        return cur.fetchone()[0]


def insert_readings(conn, user_id, rows):
    values = [
        (
            user_id,
            row["reading_time"],
            row["glucose_mg_dl"],
            row.get("trend"),
            row.get("trend_rate"),
            row.get("transmitter_id"),
            row.get("is_backfilled"),
        )
        for row in rows
    ]
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO dexcom.cgm_reading
                (user_id, reading_time, glucose_mg_dl, trend,
                 trend_rate, transmitter_id, is_backfilled, source)
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'subscriber')
            ON CONFLICT (user_id, reading_time) DO NOTHING
            """,
            values,
        )
    return len(values)


def save_patient(conn, subscription, rows):
    """Store one patient's readings for one poll in one transaction."""
    try:
        user_id = upsert_user(conn, subscription)
        count = insert_readings(conn, user_id, rows)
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

    return [(
        "env",
        {
            "name": os.getenv("DEXCOM_FOLLOWER_NAME"),
            "region": os.getenv("DEXCOM_REGION", DEFAULT_REGION),
            "accid": os.environ["DEXCOM_FOLLOWER_ACCID"],
            "password": os.environ["DEXCOM_FOLLOWER_PASSWORD"],
            "device_key": os.getenv("DEXCOM_FOLLOWER_DEVICE_KEY"),
        },
    )]


def make_client(account):
    return DexcomFollower(
        region=account.get("region", DEFAULT_REGION),
        accid=account["accid"],
        password=account["password"],
        device_key=account.get("device_key"),
    )


def poll_account(conn, account, client):
    """Fetch and store every patient this follower account can see.

    A failure for one patient is logged and does not stop the others.
    """
    region = account.get("region", DEFAULT_REGION)
    since = datetime.now(timezone.utc) - timedelta(hours=BACKFILL_HOURS)

    subscriptions = client.get_subscriptions()
    if not subscriptions:
        log.warning("%s: no subscriptions returned - is the account following anyone?",
                    account.get("name") or "follower")
        return

    errors = []
    for subscription in subscriptions:
        subscription["region"] = region
        try:
            rows = client.get_glucose(subscription["subscription_id"], since)
            user_id, count = save_patient(conn, subscription, rows)
            log.info("Saved %d readings for subscription %s (user_id=%s)",
                     count, subscription["subscription_id"], user_id)
        except psycopg.OperationalError:
            raise  # DB connection problem: let main() reconnect
        except Exception as error:
            log.error("Error on subscription %s: %s",
                      subscription.get("subscription_id"), error)
            errors.append(error)

    if errors and len(errors) == len(subscriptions):
        raise errors[-1]


def ensure_device_key(account, client):
    """Register the device key once per process start (idempotent server-side)."""
    try:
        client.register_device_key()
        log.info("%s: device key registered", account.get("name") or "follower")
    except DexcomFollowerError as error:
        # If it is already registered Dexcom may answer with an error; log and
        # continue - the read calls will reveal if the key is actually bad.
        log.warning("%s: device key registration returned %s",
                    account.get("name") or "follower", error)


# ------------------------------------------------------------------- main ---

def main():
    load_dotenv()
    poll_interval = int(os.getenv("POLL_INTERVAL_SECONDS", str(DEFAULT_POLL_INTERVAL)))

    accounts = load_accounts()
    log.info("Loaded %d follower account(s): %s",
             len(accounts), [name for name, _ in accounts])

    conn = psycopg.connect(**connection_options())
    log.info("Connected to the database, server time %s",
             conn.execute("SELECT NOW()").fetchone()[0])
    conn.commit()

    clients = {}
    failure_counts = {}

    for name, account in accounts:
        try:
            clients[name] = make_client(account)
            ensure_device_key(account, clients[name])
        except Exception as error:
            log.error("Could not initialise %s: %s", name, error)

    while True:
        for index, (name, account) in enumerate(accounts):
            client = clients.get(name)
            if client is None:
                continue
            try:
                poll_account(conn, account, client)
                failure_counts[name] = 0
            except psycopg.OperationalError as error:
                log.error("Database connection error while processing %s: %s", name, error)
                try:
                    conn.close()
                except Exception:
                    pass
                try:
                    conn = psycopg.connect(**connection_options())
                    log.info("Reconnected to the database")
                except Exception as reconnect_error:
                    log.error("Failed to reconnect to the database: %s", reconnect_error)
            except Exception as error:
                failures = failure_counts.get(name, 0) + 1
                failure_counts[name] = failures
                log.error("Error while processing %s: %s", name, error)
                if failures % FAILURE_WARNING_THRESHOLD == 0:
                    log.warning("%s failed %d consecutive times - check the accid, "
                                "device key, region or the Follow setup", name, failures)

            if index + 1 < len(accounts):
                time.sleep(5)

        time.sleep(poll_interval)


if __name__ == "__main__":
    main()
