"""Standalone probe for the Dexcom *follower* (Subscriber) API.

A probe, not part of the library and not the uploader. It does NOT touch the
database. Run it with a Dexcom follower account to see whether follower-side
reading works for you. The signing lives in dexcom_follower.py (shared with
dexcom_follower_uploading.py).

Background and the current blocker are documented in dexcom_follower.py and
FOLLOWER_ACCID_CAPTURE.md. In short: the request signing works
(DeviceKeys returns 200), but reading needs the Follow app's real subscriber
account id, which cannot be derived from the username/password.

Usage
-----
    pip install pycryptodome requests python-dotenv

In .env (same file as the carelink / libre uploaders) set a password plus
either the subscriber account id or a username to resolve a (publisher-side) id:

    DEXCOM_REGION=ous
    DEXCOM_FOLLOWER_ACCID=...        # the Follow app's subscriber account id
    DEXCOM_FOLLOWER_PASSWORD=...
    # or, to resolve an id from a login (publisher-side; for testing):
    DEXCOM_FOLLOWER_USERNAME=...

Then:

    python dexcom_follower_test.py --region ous --register-key
"""

from __future__ import annotations

import argparse
import json
import os

from dexcom_follower import BASE_URLS, DexcomFollower, DexcomFollowerError

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*_args, **_kwargs):
        return False


def _report(label, result):
    print(f"\n=== {label} ===")
    print(json.dumps(result, indent=2, sort_keys=True, default=str)[:2500])


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--region",
        default=os.getenv("DEXCOM_REGION", "ous"),
        choices=sorted(BASE_URLS),
    )
    parser.add_argument("--register-key", action="store_true")
    args = parser.parse_args()

    accid = os.getenv("DEXCOM_FOLLOWER_ACCID")
    username = os.getenv("DEXCOM_FOLLOWER_USERNAME")
    password = os.getenv("DEXCOM_FOLLOWER_PASSWORD")
    device_key = os.getenv("DEXCOM_FOLLOWER_DEVICE_KEY")

    if not password or not (accid or username):
        parser.error(
            "Set DEXCOM_FOLLOWER_PASSWORD plus either DEXCOM_FOLLOWER_ACCID "
            "(UUID) or DEXCOM_FOLLOWER_USERNAME (email/phone) in .env."
        )

    if not accid:
        # Publisher-side id; whether it equals the subscriber id is the test.
        try:
            accid = DexcomFollower.resolve_account_id(args.region, username, password)
        except DexcomFollowerError as error:
            parser.error(f"Could not resolve account id from username: {error}")

    client = DexcomFollower(args.region, accid, password, device_key)
    print(f"Region     : {args.region} ({BASE_URLS[args.region]})")
    print(f"Account id : (len {len(accid)})")
    print(f"Device key : {client.device_key}")
    print("(save it as DEXCOM_FOLLOWER_DEVICE_KEY to reuse it)")

    if args.register_key:
        try:
            _report("DeviceKeys (register)", client.register_device_key())
        except DexcomFollowerError as error:
            _report("DeviceKeys (register) ERROR", {"code": error.code, "message": error.message})

    try:
        subs = client.get_subscriptions()
        _report("Subscriptions", subs)
        for sub in subs:
            from datetime import datetime, timedelta, timezone

            since = datetime.now(timezone.utc) - timedelta(hours=24)
            rows = client.get_glucose(sub["subscription_id"], since)
            _report(f"Glucose for {sub['subscription_id']} ({len(rows)} rows)", rows[:5])
    except DexcomFollowerError as error:
        _report("Read ERROR", {"code": error.code, "message": error.message})
        print(
            "\n'CallerDoesNotHaveSubscriberAccount' means the account id is not "
            "the Follow app's subscriber id - capture the real one (see "
            "FOLLOWER_ACCID_CAPTURE.md) and set DEXCOM_FOLLOWER_ACCID."
        )


if __name__ == "__main__":
    main()
