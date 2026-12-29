"""Create the `dexcom` schema in the database set by DB_NAME in .env.

This can be a dedicated database (e.g. dexcom_db) or one shared with other
data such as CareLink or Libre, since the tables live in their own `dexcom`
schema. The database itself must already exist.

Same shape as create_libre_schema.py / create_carelink_schema.py: one row per
patient in `app_user`, glucose rows in `cgm_reading`, deduplicated so re-reading
the rolling 24h window backfills gaps missed while the uploader was down.

This schema is for the Dexcom *patient* (Share/Publisher) API, which pydexcom
uses: it returns glucose readings only (value, trend, time), no patient
details, so the human-readable name comes from the users/*.json file.
"""

import os

import psycopg
from dotenv import load_dotenv


SCHEMA_SQL = """
CREATE SCHEMA IF NOT EXISTS dexcom;

-- One row per Dexcom patient (sensor wearer). account_id is the stable Dexcom
-- account id (UUID) that pydexcom resolves at login; name comes from the
-- users/*.json file since the Share API does not return it.
CREATE TABLE IF NOT EXISTS dexcom.app_user (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id TEXT NOT NULL UNIQUE,     -- Dexcom account id (UUID)
    name TEXT,                           -- label from the account's JSON file
    region TEXT                          -- 'us', 'ous' or 'jp'
);

CREATE TABLE IF NOT EXISTS dexcom.cgm_reading (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES dexcom.app_user(id) ON DELETE CASCADE,
    reading_time TIMESTAMPTZ NOT NULL,   -- reading time (DT), stored in UTC
    glucose_mg_dl NUMERIC NOT NULL,      -- Value, mg/dL
    trend TEXT,                          -- trend direction, e.g. 'Flat'
    trend_arrow TEXT,                    -- unicode arrow, e.g. '→'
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
