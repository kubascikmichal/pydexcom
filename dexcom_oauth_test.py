"""Standalone probe for the Dexcom API v3 (OAuth) path - no database.

Run it after dexcom_oauth_authorize.py has saved a users/<name>.json. It
refreshes the access token and fetches a window of EGVs, printing a summary and
a few rows, so you can confirm data flows (e.g. sandbox User7 = G7) before
wiring up the database / running dexcom_oauth_uploading.py.

    python dexcom_oauth_test.py michal          # last 24h
    python dexcom_oauth_test.py michal --hours 6

Reads DEXCOM_CLIENT_ID / DEXCOM_CLIENT_SECRET from .env. The account's env comes
from its JSON file (falls back to DEXCOM_ENV). Like the real uploader, it writes
the rotated refresh token back to the file.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

import dexcom_oauth


def main():
    load_dotenv(str(Path(__file__).with_name(".env")))

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="account label; reads <USER_FILES>/<name>.json")
    parser.add_argument("--hours", type=int, default=24, help="window size (default 24)")
    args = parser.parse_args()

    client_id = os.environ["DEXCOM_CLIENT_ID"]
    client_secret = os.environ["DEXCOM_CLIENT_SECRET"]
    users_dir = os.getenv("USER_FILES", "users")

    path = Path(users_dir) / f"{args.name}.json"
    if not path.exists():
        raise SystemExit(
            f"{path} not found - run dexcom_oauth_authorize.py {args.name} first."
        )
    data = json.loads(path.read_text())
    env = data.get("env", os.getenv("DEXCOM_ENV", "SANDBOX"))

    print(f"Account {args.name!r}  env={env}")
    token = dexcom_oauth.refresh_access_token(
        env, client_id, client_secret, data["refresh_token"]
    )
    if token.get("refresh_token"):
        data["refresh_token"] = token["refresh_token"]
        path.write_text(json.dumps(data, indent=2) + "\n")
    print("Token refreshed OK; refresh token rotated and saved.")

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=args.hours)
    payload = dexcom_oauth.get_egvs(env, token["access_token"], start, end)

    records = payload.get("records") or []
    print(f"unit={payload.get('unit')}  records={len(records)} "
          f"over last {args.hours}h")
    for record in records[:5]:
        print(
            f"  {record.get('systemTime')}  "
            f"value={record.get('realtimeValue', record.get('value'))}  "
            f"trend={record.get('trend')}  "
            f"rate={record.get('trendRate')}  tx={record.get('transmitterId')}"
        )
    if len(records) > 5:
        print(f"  ... and {len(records) - 5} more")
    if not records:
        print("  (no readings in this window - try a wider --hours or a different "
              "sandbox user)")


if __name__ == "__main__":
    main()
