"""Standalone test for the Dexcom *follower* (Subscriber) API.

This is a probe, not part of the library and not the uploader. It does NOT
touch the database. Run it with a Dexcom *follower* account (the account that
was invited to follow a patient, e.g. via the Dexcom Follow app) to find out
whether follower-side reading works for you before we build an uploader on it.

Background
----------
pydexcom itself logs in as the *patient* (the sensor wearer) and reads
`Publisher/ReadPublisherLatestGlucoseValues`. That is well understood and
reliable, but needs the patient's own credentials.

The Dexcom Follow app instead uses undocumented `Subscriber/...` endpoints.
Their request bodies are a JWT-like string of three dot-separated parts
(header . payload . signature), where the signature is a truncated HMAC keyed
on a per-account "device key". This probe reproduces that signing, following
the 2023 proof of concept by GitHub user Wh1terat:
    https://gist.github.com/Wh1terat/437a9274c7790aea75a208a944d255b7
and the traffic captured in:
    https://gist.github.com/StephenBlackWasAlreadyTaken/adb0525344bedade1e25

None of this is guaranteed to still work: the API is unofficial and Dexcom can
change it at any time. The point of this script is to tell us, quickly, which
of these is true for your account:

  1. Follower reading works out of the box with a registered device key.
  2. It needs a device-key registration step first (DeviceKeys), which this
     script attempts when you pass --register-key.
  3. It does not work, and we fall back to the patient-login design.

Usage
-----
    pip install pycryptodome requests python-dotenv

Put the follower account's internal account id and password in .env (see
.env_example): these are the UUID-style AccId and password the Follow app
uses, NOT necessarily your email + password. If you only have an email/password
login, try them first; if the server answers with an account/device-key error,
that tells us a Follow-app-style account id is required.

    # just try to read, using an already-registered device key:
    python dexcom_follower_test.py --region ous

    # register a fresh random device key for this account first, then read:
    python dexcom_follower_test.py --region ous --register-key

Environment (.env), same file as the carelink / libre uploaders:
    DEXCOM_REGION          us | ous | jp          (default: ous)
    DEXCOM_FOLLOWER_ACCID  follower account id (UUID-style)
    DEXCOM_FOLLOWER_PASSWORD
    DEXCOM_FOLLOWER_DEVICE_KEY   persisted device key (UUID); optional
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import secrets
import uuid
from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone

import requests

try:
    from dotenv import load_dotenv
except ImportError:  # dotenv is optional for a quick probe
    def load_dotenv(*_args, **_kwargs):
        return False

from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.Hash import HMAC, SHA256
from Crypto.PublicKey import RSA


def _pkcs7_pad(data, block_size=AES.block_size):
    """PKCS#7 pad, so we need neither Crypto.Util.Padding (pycryptodome only)
    nor a specific Crypto flavour: works under pycrypto and pycryptodome."""
    padding = block_size - (len(data) % block_size)
    return data + bytes([padding]) * padding


# Regional Share hosts, same set pydexcom uses.
BASE_URLS = {
    "us": "https://share2.dexcom.com/ShareWebServices/Services",
    "ous": "https://shareous1.dexcom.com/ShareWebServices/Services",
    "jp": "https://share.dexcom.jp/ShareWebServices/Services",
}

# Application id the Follow app presents. The JP app uses a different one in
# pydexcom; the follower captures all show this US/OUS id, so start with it.
APP_ID = "d89443d2-327c-4a6f-89e5-496bbb0317db"

# RSA public key the Follow app uses to wrap the per-request AES key. Taken
# from the Wh1terat proof of concept; may be rotated by Dexcom at any time.
RSA_PUBKEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAhR1op97RL74ZPlwmTCz/
gqJBmezl9XnEd9+qGtBadd9GP8yxTvhxysxS35Hs0vdRty7/uvOiG26Bmy2NAsUw
xaaTy9Jf7Knceg4Zb5HpxcZR7Oku7RBuP9wTqDvLw/DLWIpq/n3norwwfZ5kQtB2
Q6n/WN6DS6dkJvWozXJS1moBoN66znX3jJDMaq8KSW6xOg1tBPoA7ki3Kgb/NeO8
xspYhWtjuC7HHxI5O+1elaGgs+Bb5qB2ctKqs909gtcrH62Vo+CdeMVdOHlluaTP
TwudnaVu5zSu0ubcMyca0I4O8IloPJT3buExc2iP4uZtN3lfpjft7PGXAp95QMS4
1wIDAQAB
-----END PUBLIC KEY-----"""


class DexcomFollower:
    """Minimal client for the Dexcom Subscriber (Follow) API."""

    def __init__(self, base_url, accid, password, device_key):
        self._base_url = base_url
        self._appid = APP_ID
        self._accid = accid
        self._password = password
        self._device_key = device_key
        self._session = requests.Session()
        self._session.headers.update(
            {
                "User-Agent": "Dexcom%20Follow/3554 CFNetwork/3826.600.41 Darwin/24.6.0",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )

    # -- JWT-like signing ---------------------------------------------------

    @dataclass
    class _Base:
        def __post_init__(self):
            self.Timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @dataclass
    class _EncKey:
        KeyId: int
        Key: str
        IV: str

    @dataclass
    class _HeaderEnc(_Base):
        AccId: str
        AppId: str
        EncKey: "DexcomFollower._EncKey"
        IsZip: int
        Timestamp: str = field(init=False)

    @dataclass
    class _HeaderPlain(_Base):
        AccId: str
        AppId: str
        IsZip: int
        Timestamp: str = field(init=False)

    @staticmethod
    def _b64(data, gz=False):
        if isinstance(data, str):
            data = data.encode()
        if gz:
            data = gzip.compress(data)
        return urlsafe_b64encode(data).decode().replace("=", "")

    def _rsa(self, data):
        cipher = PKCS1_v1_5.new(RSA.importKey(RSA_PUBKEY))
        return self._b64(cipher.encrypt(data))

    @staticmethod
    def _aes(data, key, iv):
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return DexcomFollower._b64(cipher.encrypt(_pkcs7_pad(data)))

    @staticmethod
    def _hmac(data, secret):
        mac = HMAC.new(secret.encode(), digestmod=SHA256)
        mac.update(data.encode())
        # Dexcom truncates the digest to 16 bytes before base64url.
        return DexcomFollower._b64(mac.digest()[:16])

    def _signing_key(self, salt_uuid):
        """Derive the per-request signing key from account id and a salt UUID."""
        tmp = self._hmac(salt_uuid, self._accid + salt_uuid)
        return self._accid + self._hmac(salt_uuid, self._accid + tmp)

    @staticmethod
    def _json(data):
        if is_dataclass(data):
            data = asdict(data)
        return json.dumps(data, separators=(",", ":"))

    def _jwt(self, header, payload_b64, salt_uuid):
        jwt = f"{self._b64(self._json(header))}.{payload_b64}"
        jwt += f".{self._hmac(jwt, self._signing_key(salt_uuid))}"
        return f'"{jwt}"'

    def _payload(self, data, enc=False):
        if not isinstance(data, str):
            data = self._json(data)
        iszip = 1 if len(data) > 500 else 0
        if enc:
            key = secrets.token_bytes(16)
            iv = secrets.token_bytes(16)
            header = self._HeaderEnc(
                self._accid,
                self._appid,
                self._EncKey(101, self._rsa(key), self._rsa(iv)),
                iszip,
            )
            body = self._aes(self._b64(data, iszip).encode(), key, iv)
        else:
            header = self._HeaderPlain(self._accid, self._appid, iszip)
            body = self._b64(data, iszip)
        return self._jwt(header, body, self._device_key)

    # -- requests -----------------------------------------------------------

    def _post(self, endpoint, data=None, enc=False):
        response = self._session.post(
            f"{self._base_url}{endpoint}",
            data=self._payload({} if data is None else data, enc),
            timeout=30,
        )
        text = response.text
        try:
            parsed = response.json()
        except ValueError:
            parsed = None
        return response.status_code, parsed, text

    @staticmethod
    def _unwrap(parsed):
        """A Subscriber response may be {IsZip, Hmac, Content}; return the data."""
        if isinstance(parsed, dict) and "Content" in parsed:
            raw = urlsafe_b64decode(parsed["Content"] + "===")
            if parsed.get("IsZip"):
                raw = gzip.decompress(raw)
            return json.loads(raw)
        return parsed

    def register_device_key(self):
        """POST /Subscriber/DeviceKeys to register this device key."""
        body = {
            "KeyRequest": {
                "AppId": self._appid,
                "Password": self._password,
                "Key": self._device_key,
                "RequestId": str(uuid.uuid4()),
                "Timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "KeyHmac": self._hmac(
                    self._device_key, self._accid + self._device_key
                ),
            }
        }
        return self._post("/Subscriber/DeviceKeys", body, enc=True)

    def read_subscriber(self):
        """POST /Subscriber/ReadSubscriber2 - who/what this account follows."""
        return self._post("/Subscriber/ReadSubscriber2")

    def read_events(self, subscription_id=None, since=None):
        """POST /Subscriber/ReadEvents - the actual glucose stream."""
        body = {}
        if subscription_id:
            body = {
                "SubscriptionLastSyncTimestamps": [
                    {
                        "SubscriptionId": subscription_id,
                        "LastSyncTimestamps": {
                            "Glucose": since
                            or "1970-01-01T00:00:00Z",
                        },
                    }
                ]
            }
        return self._post("/Subscriber/ReadEvents", body)


def _report(label, result):
    status, parsed, text = result
    print(f"\n=== {label}: HTTP {status} ===")
    if parsed is None:
        print(text[:1000] if text else "(empty body)")
        return None
    try:
        unwrapped = DexcomFollower._unwrap(parsed)
    except Exception as error:  # noqa: BLE001 - probe, show whatever happened
        print(f"(could not unwrap response: {error!r})")
        print(json.dumps(parsed, indent=2)[:1500])
        return parsed
    print(json.dumps(unwrapped, indent=2, sort_keys=True)[:2000])
    return unwrapped


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--region",
        default=os.getenv("DEXCOM_REGION", "ous"),
        choices=sorted(BASE_URLS),
    )
    parser.add_argument(
        "--register-key",
        action="store_true",
        help="register a device key (random, or DEXCOM_FOLLOWER_DEVICE_KEY) first",
    )
    parser.add_argument("--subscription-id", default=None)
    args = parser.parse_args()

    accid = os.getenv("DEXCOM_FOLLOWER_ACCID")
    password = os.getenv("DEXCOM_FOLLOWER_PASSWORD")
    if not accid or not password:
        parser.error(
            "Set DEXCOM_FOLLOWER_ACCID and DEXCOM_FOLLOWER_PASSWORD in .env "
            "(the follower account's Follow-app account id and password)."
        )

    device_key = os.getenv("DEXCOM_FOLLOWER_DEVICE_KEY") or str(uuid.uuid4())
    print(f"Region       : {args.region} ({BASE_URLS[args.region]})")
    print(f"Account id   : {accid}")
    print(f"Device key   : {device_key}")
    print("(save the device key as DEXCOM_FOLLOWER_DEVICE_KEY to reuse it)")

    client = DexcomFollower(BASE_URLS[args.region], accid, password, device_key)

    if args.register_key:
        _report("DeviceKeys (register)", client.register_device_key())

    sub = _report("ReadSubscriber2", client.read_subscriber())

    subscription_id = args.subscription_id
    if not subscription_id and isinstance(sub, dict):
        subs = sub.get("Subscriptions") or sub.get("subscriptions") or []
        if subs and isinstance(subs, list):
            subscription_id = (
                subs[0].get("SubscriptionId")
                or subs[0].get("Id")
            )
            print(f"\nUsing first subscription id: {subscription_id}")

    _report("ReadEvents", client.read_events(subscription_id))

    print(
        "\nDone. If ReadSubscriber2 / ReadEvents returned data, follower access "
        "works and we can build the uploader on it. If you got an "
        "'IntegrityCheckFailed' or device-key error, try --register-key once. "
        "If login itself is rejected, the account id/password are not the "
        "Follow-app pair the API expects, and we fall back to patient logins."
    )


if __name__ == "__main__":
    main()
