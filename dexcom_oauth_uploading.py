"""Poll the official Dexcom API v3 (OAuth) and store CGM readings in the
`dexcom` schema of the PostgreSQL database set by DB_NAME.

This is the automatic, Dexcom-sanctioned path that returns data for G7 accounts
(the legacy Share Publisher API - dexcom_db_data_uploading.py - returns nothing
for them). Data is retrospective (historically ~1-3h behind), which suits a
history DB.

Same shape as the other uploaders: one account per JSON file in USER_FILES,
polled in a loop; every poll re-reads a rolling window and inserts with
ON CONFLICT DO NOTHING, so gaps missed while the uploader was down get
backfilled. Rows are written with source='v3'.

Prerequisites (see .env_example and dexcom_oauth_authorize.py):
  * a Dexcom developer app (DEXCOM_CLIENT_ID / DEXCOM_CLIENT_SECRET) and, for a
    real account, Dexcom-granted production access;
  * each account authorised once with dexcom_oauth_authorize.py, which writes
    the refresh token into users/<name>.json.

Account file format (users/<name>.json), written by the authorise helper:
    {
        "name": "michal",
        "env": "EU",                 # SANDBOX | US | EU | JP
        "refresh_token": "...",      # rotated and rewritten on every poll
        "unit": "mg/dL"              # optional; stored values are always mg/dL
    }

Dexcom rotates the refresh token on each refresh, so this uploader writes the
new one back to the file immediately. If that file is lost or a refresh is
rejected (invalid_grant), re-run dexcom_oauth_authorize.py for that account.
"""

import json
import logging as log
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
import requests
from dotenv import load_dotenv

import dexcom_oauth
from create_dexcom_schema import connection_options

FORMAT = "[%(asctime)s:%(levelname)s] %(message)s"
log.basicConfig(format=FORMAT, datefmt="%Y-%m-%d %H:%M:%S", level=log.INFO)

SOURCE = "v3"

# Dexcom produces one reading every 5 minutes. Because the data is delayed by a
# few hours, polling faster than that gains nothing.
DEFAULT_POLL_INTERVAL = 300

# Rolling window re-read every poll: wide enough to backfill a long outage and
# to cover the API's retrospective delay, well under the v3 30-day cap.
WINDOW_HOURS = 24

# app_user.account_id is unique; v3 gives no external id, so key on the label.
# The "v3:" prefix keeps it from colliding with Publisher-API account UUIDs.
ACCOUNT_ID_PREFIX = "v3:"

MMOL_TO_MGDL = 18.0182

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


def insert_readings(conn, user_id, rows):
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO dexcom.cgm_reading
                (user_id, reading_time, glucose_mg_dl, trend, trend_rate,
                 transmitter_id, source)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (user_id, reading_time) DO NOTHING
            """,
            rows,
        )
    return len(rows)


def save_readings(conn, account_id, name, region, rows):
    try:
        user_id = upsert_user(conn, account_id, name, region)
        full_rows = [(user_id, *row) for row in rows]
        count = insert_readings(conn, user_id, full_rows)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return user_id, count


# ----------------------------------------------------------------- parsing ---

def _parse_time(value):
    """Parse a v3 systemTime into a UTC-aware datetime.

    systemTime is UTC; it may arrive with or without a trailing 'Z'.
    """
    if not value:
        return None
    text = value.replace("Z", "+00:00") if value.endswith("Z") else value
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _to_mgdl(value, unit):
    if value is None:
        return None
    return round(value * MMOL_TO_MGDL) if (unit or "").lower() == "mmol/l" else value


def records_to_rows(payload):
    """Turn a v3 egvs payload into cgm_reading tuples (without user_id)."""
    unit = payload.get("unit")
    rows = []
    for record in payload.get("records") or []:
        reading_time = _parse_time(record.get("systemTime"))
        raw_value = record.get("realtimeValue")
        if raw_value is None:
            raw_value = record.get("value")
        glucose = _to_mgdl(raw_value, unit)
        if reading_time is None or glucose is None:
            # Gap/calibration markers carry no usable glucose value.
            continue
        rows.append(
            (
                reading_time,
                glucose,
                record.get("trend"),
                record.get("trendRate"),
                record.get("transmitterId"),
                SOURCE,
            )
        )
    return rows


# --------------------------------------------------------------- accounts ---

def load_accounts():
    users_dir = os.getenv("USER_FILES", "users")
    accounts = []
    for file in sorted(Path(users_dir).glob("*.json")):
        with open(file) as handle:
            data = json.load(handle)
        if "refresh_token" not in data:
            # Skip files for the other uploaders (follower/patient) living in
            # the same folder - only v3 files carry a refresh_token.
            continue
        accounts.append((file, data))
    return accounts


def save_refresh_token(path, data, new_refresh_token):
    """Persist the rotated refresh token back to the account file at once."""
    data["refresh_token"] = new_refresh_token
    path.write_text(json.dumps(data, indent=2) + "\n")


def poll_account(conn, path, data, client_id, client_secret):
    env = data.get("env", os.getenv("DEXCOM_ENV", "SANDBOX"))
    name = data.get("name", path.stem)

    token_response = dexcom_oauth.refresh_access_token(
        env, client_id, client_secret, data["refresh_token"]
    )
    # Dexcom rotates the refresh token - store the new one before anything else
    # can fail, or the account would be stranded on a spent token.
    if token_response.get("refresh_token"):
        save_refresh_token(path, data, token_response["refresh_token"])
    access_token = token_response["access_token"]

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=WINDOW_HOURS)
    payload = dexcom_oauth.get_egvs(env, access_token, start, end)

    rows = records_to_rows(payload)
    account_id = f"{ACCOUNT_ID_PREFIX}{name}"
    user_id, count = save_readings(conn, account_id, name, env.lower(), rows)
    log.info("Saved %d readings for %s (user_id=%s)", count, name, user_id)


# ------------------------------------------------------------------- main ---

def main():
    load_dotenv(str(Path(__file__).with_name(".env")))
    poll_interval = int(
        os.getenv("POLL_INTERVAL_SECONDS", str(DEFAULT_POLL_INTERVAL))
    )
    client_id = os.environ["DEXCOM_CLIENT_ID"]
    client_secret = os.environ["DEXCOM_CLIENT_SECRET"]

    accounts = load_accounts()
    if not accounts:
        raise SystemExit(
            "No v3 account files found in USER_FILES. Run "
            "dexcom_oauth_authorize.py <name> first."
        )
    log.info(
        "Loaded %d Dexcom v3 account(s): %s",
        len(accounts),
        [data.get("name", path.stem) for path, data in accounts],
    )

    conn = psycopg.connect(**connection_options())
    log.info(
        "Connected to the database, server time %s",
        conn.execute("SELECT NOW()").fetchone()[0],
    )
    conn.commit()

    failure_counts = {}
    stopped = set()  # accounts whose refresh token Dexcom rejected

    while True:
        for index, (path, data) in enumerate(accounts):
            name = data.get("name", path.stem)
            if name in stopped:
                continue
            try:
                poll_account(conn, path, data, client_id, client_secret)
                failure_counts[name] = 0
            except psycopg.OperationalError as error:
                log.error("Database connection error for %s: %s", name, error)
                try:
                    conn.close()
                except Exception:
                    pass
                try:
                    conn = psycopg.connect(**connection_options())
                    log.info("Reconnected to the database")
                except Exception as reconnect_error:
                    log.error("Failed to reconnect: %s", reconnect_error)
            except requests.HTTPError as error:
                response = error.response
                body = response.text if response is not None else ""
                status = response.status_code if response is not None else "?"
                # A rejected refresh token will not fix itself; stop retrying so
                # we do not spin, and tell the operator to re-authorise.
                if response is not None and response.status_code in (400, 401) \
                        and "invalid_grant" in body:
                    log.error(
                        "Refresh token rejected for %s (invalid_grant) - re-run "
                        "dexcom_oauth_authorize.py %s", name, name,
                    )
                    stopped.add(name)
                else:
                    failures = failure_counts.get(name, 0) + 1
                    failure_counts[name] = failures
                    log.error("HTTP %s for %s: %s", status, name, body[:300])
                    if failures % FAILURE_WARNING_THRESHOLD == 0:
                        log.warning(
                            "%s failed %d consecutive times - check the dev app, "
                            "env and Dexcom status", name, failures,
                        )
            except Exception as error:
                failures = failure_counts.get(name, 0) + 1
                failure_counts[name] = failures
                log.error("Unexpected error for %s: %s", name, error)

            if index + 1 < len(accounts):
                time.sleep(5)

        if len(stopped) == len(accounts):
            log.error("All accounts stopped (tokens rejected) - exiting")
            return

        time.sleep(poll_interval)


if __name__ == "__main__":
    main()
