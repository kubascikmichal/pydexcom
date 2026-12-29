"""Create the `dexcom` schema in the database set by DB_NAME in .env.

This can be a dedicated database (e.g. dexcom_db) or one shared with other
data such as CareLink or Libre, since the tables live in their own `dexcom`
schema. The database itself must already exist.

Same shape as create_libre_schema.py / create_carelink_schema.py: one row per
patient in `app_user`, glucose rows in `cgm_reading`, deduplicated so re-reading
the rolling window backfills gaps missed while the uploader was down.

The schema serves three uploaders, each tagging rows with its own `source`:
  - dexcom_db_data_uploading.py       (patient / Publisher API, via pydexcom)
      keys app_user on account_id; writes glucose_mg_dl, trend, trend_arrow;
      source='publisher'. Returns no data for G7 accounts (Dexcom-side).
  - dexcom_follower_uploading.py      (follower / Subscriber API)
      keys app_user on patient_id (the subscription id); also writes trend_rate,
      transmitter_id, is_backfilled; source='subscriber'.
  - dexcom_oauth_uploading.py         (official Dexcom API v3, OAuth)
      keys app_user on account_id = 'v3:<name>'; writes glucose_mg_dl, trend,
      trend_rate, transmitter_id; source='v3'. The automatic path that DOES
      return G7 data (retrospective, ~1-3h behind). See dexcom_oauth_authorize.py.
Both account_id and patient_id are nullable-unique, so each uploader upserts on
its own key without colliding.
"""

import os

import psycopg
from dotenv import load_dotenv


SCHEMA_SQL = """
CREATE SCHEMA IF NOT EXISTS dexcom;

CREATE TABLE IF NOT EXISTS dexcom.app_user (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    patient_id TEXT UNIQUE,              -- follower: subscription id
    account_id TEXT UNIQUE,              -- patient: Dexcom account id (UUID)
    name TEXT,                           -- label from the account's JSON file
    first_name TEXT,                     -- follower API, when provided
    last_name TEXT,                      -- follower API, when provided
    region TEXT                          -- 'us', 'ous' or 'jp'
);

CREATE TABLE IF NOT EXISTS dexcom.cgm_reading (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES dexcom.app_user(id) ON DELETE CASCADE,
    reading_time TIMESTAMPTZ NOT NULL,   -- reading time, stored in UTC
    glucose_mg_dl NUMERIC NOT NULL,      -- mg/dL
    trend TEXT,                          -- direction, e.g. 'Flat'
    trend_arrow TEXT,                    -- unicode arrow (patient API)
    trend_rate NUMERIC,                  -- mg/dL per minute (follower API)
    transmitter_id TEXT,                 -- TXId (follower API)
    is_backfilled BOOLEAN,               -- IsBackfilled (follower API)
    source TEXT NOT NULL DEFAULT 'publisher',  -- 'publisher' or 'subscriber'
    UNIQUE (user_id, reading_time)
);
"""


def connection_options():
    return {
        "host": os.getenv("DB_HOST"),
        "port": os.getenv("DB_PORT"),
        "dbname": os.getenv("DB_NAME"),
        "user": os.getenv("DB_USER"),
        "password": os.getenv("DB_PASSWORD"),
    }


def create_schema(conn):
    with conn.cursor() as cur:
        cur.execute(SCHEMA_SQL)


def main():
    load_dotenv()

    with psycopg.connect(**connection_options()) as conn:
        create_schema(conn)

    print("Dexcom schema is ready.")


if __name__ == "__main__":
    main()
