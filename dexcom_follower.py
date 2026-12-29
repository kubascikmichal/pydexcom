"""Shared client for the Dexcom *follower* (Subscriber / Follow app) API.

Used by both dexcom_follower_test.py (the probe) and
dexcom_follower_uploading.py (the uploader).

What is verified: the request signing. `Subscriber/DeviceKeys` returns HTTP 200
with this scheme (JWT-like header.payload.signature, signature = truncated
HMAC-SHA256 over a key derived from the account id and device key; the
DeviceKeys body is additionally AES-encrypted with an RSA-wrapped key). Based
on the 2023 proof of concept by GitHub user Wh1terat:
    https://gist.github.com/Wh1terat/437a9274c7790aea75a208a944d255b7

What is NOT yet verified: the exact JSON shapes of ReadSubscriber2 and
ReadEvents responses, because reaching them needs the Follow app's real
subscriber account id (see FOLLOWER_ACCID_CAPTURE.md). The high-level
get_subscriptions() / get_glucose() parsing below is therefore defensive and
based on the captured examples in:
    https://gist.github.com/StephenBlackWasAlreadyTaken/adb0525344bedade1e25
Expect to adjust field names once a live response is in hand.
"""

from __future__ import annotations

import gzip
import json
import secrets
import uuid
from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from typing import Any

import requests
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.Hash import HMAC, SHA256
from Crypto.PublicKey import RSA


# Regional Share hosts, same set pydexcom uses.
BASE_URLS = {
    "us": "https://share2.dexcom.com/ShareWebServices/Services",
    "ous": "https://shareous1.dexcom.com/ShareWebServices/Services",
    "jp": "https://share.dexcom.jp/ShareWebServices/Services",
}

# Application id the Follow app presents (US/OUS captures).
APP_ID = "d89443d2-327c-4a6f-89e5-496bbb0317db"

USER_AGENT = "Dexcom%20Follow/3554 CFNetwork/3826.600.41 Darwin/24.6.0"

# RSA public key the Follow app uses to wrap the per-request AES key. From the
# Wh1terat PoC; Dexcom may rotate it.
RSA_PUBKEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAhR1op97RL74ZPlwmTCz/
gqJBmezl9XnEd9+qGtBadd9GP8yxTvhxysxS35Hs0vdRty7/uvOiG26Bmy2NAsUw
xaaTy9Jf7Knceg4Zb5HpxcZR7Oku7RBuP9wTqDvLw/DLWIpq/n3norwwfZ5kQtB2
Q6n/WN6DS6dkJvWozXJS1moBoN66znX3jJDMaq8KSW6xOg1tBPoA7ki3Kgb/NeO8
xspYhWtjuC7HHxI5O+1elaGgs+Bb5qB2ctKqs909gtcrH62Vo+CdeMVdOHlluaTP
TwudnaVu5zSu0ubcMyca0I4O8IloPJT3buExc2iP4uZtN3lfpjft7PGXAp95QMS4
1wIDAQAB
-----END PUBLIC KEY-----"""


def _pkcs7_pad(data: bytes, block_size: int = AES.block_size) -> bytes:
    """PKCS#7 pad; avoids Crypto.Util.Padding so this works under both
    pycrypto and pycryptodome."""
    padding = block_size - (len(data) % block_size)
    return data + bytes([padding]) * padding


class DexcomFollowerError(Exception):
    """A Subscriber API call returned a Dexcom error payload."""

    def __init__(self, code: str | None, message: str | None):
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def parse_timestamp(value: str | None) -> datetime | None:
    """Parse a Subscriber-API ISO-8601 timestamp (with offset or trailing Z)
    into an aware datetime in UTC."""
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class DexcomFollower:
    """Minimal client for the Dexcom Subscriber (Follow) API."""

    def __init__(
        self,
        region: str,
        accid: str,
        password: str,
        device_key: str | None = None,
    ) -> None:
        if region not in BASE_URLS:
            raise ValueError(f"region must be one of {sorted(BASE_URLS)}")
        self._base_url = BASE_URLS[region]
        self._region = region
        self._accid = accid
        self._password = password
        self._device_key = device_key or str(uuid.uuid4())
        self._session = requests.Session()
        self._session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )

    @property
    def device_key(self) -> str:
        return self._device_key

    # -- account id resolution (publisher-side; for the probe) --------------

    @staticmethod
    def resolve_account_id(region: str, username: str, password: str) -> str:
        """Resolve an account id from a username via AuthenticatePublisherAccount.

        NOTE: this is the *publisher-side* id. It is NOT guaranteed to be the
        Follow app's subscriber account id - that is the open question the
        probe tests. Provided only so the probe can run from a username.
        """
        resp = requests.post(
            f"{BASE_URLS[region]}/General/AuthenticatePublisherAccount",
            json={
                "accountName": username,
                "password": password,
                "applicationId": APP_ID,
            },
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=30,
        )
        text = resp.text.strip().strip('"')
        if len(text) != 36:
            raise DexcomFollowerError(
                "AccountIdUnresolved",
                f"HTTP {resp.status_code}: {resp.text[:200]}",
            )
        return text

    # -- JWT-like signing ---------------------------------------------------

    @dataclass
    class _Base:
        def __post_init__(self) -> None:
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
    def _b64(data: Any, gz: bool = False) -> str:
        if isinstance(data, str):
            data = data.encode()
        if gz:
            data = gzip.compress(data)
        return urlsafe_b64encode(data).decode().replace("=", "")

    def _rsa(self, data: bytes) -> str:
        cipher = PKCS1_v1_5.new(RSA.importKey(RSA_PUBKEY))
        return self._b64(cipher.encrypt(data))

    @staticmethod
    def _aes(data: bytes, key: bytes, iv: bytes) -> str:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return DexcomFollower._b64(cipher.encrypt(_pkcs7_pad(data)))

    @staticmethod
    def _hmac(data: str, secret: str) -> str:
        mac = HMAC.new(secret.encode(), digestmod=SHA256)
        mac.update(data.encode())
        return DexcomFollower._b64(mac.digest()[:16])

    def _signing_key(self, salt_uuid: str) -> str:
        tmp = self._hmac(salt_uuid, self._accid + salt_uuid)
        return self._accid + self._hmac(salt_uuid, self._accid + tmp)

    @staticmethod
    def _json(data: Any) -> str:
        if is_dataclass(data):
            data = asdict(data)
        return json.dumps(data, separators=(",", ":"))

    def _jwt(self, header: Any, payload_b64: str, salt_uuid: str) -> str:
        jwt = f"{self._b64(self._json(header))}.{payload_b64}"
        jwt += f".{self._hmac(jwt, self._signing_key(salt_uuid))}"
        return f'"{jwt}"'

    def _payload(self, data: Any, enc: bool = False) -> str:
        if not isinstance(data, str):
            data = self._json(data)
        iszip = 1 if len(data) > 500 else 0
        if enc:
            key = secrets.token_bytes(16)
            iv = secrets.token_bytes(16)
            header = self._HeaderEnc(
                self._accid,
                APP_ID,
                self._EncKey(101, self._rsa(key), self._rsa(iv)),
                iszip,
            )
            body = self._aes(self._b64(data, iszip).encode(), key, iv)
        else:
            header = self._HeaderPlain(self._accid, APP_ID, iszip)
            body = self._b64(data, iszip)
        return self._jwt(header, body, self._device_key)

    # -- requests -----------------------------------------------------------

    def _post(
        self, endpoint: str, data: Any = None, enc: bool = False
    ) -> tuple[int, Any, str]:
        response = self._session.post(
            f"{self._base_url}{endpoint}",
            data=self._payload({} if data is None else data, enc),
            timeout=30,
        )
        try:
            parsed = response.json()
        except ValueError:
            parsed = None
        return response.status_code, parsed, response.text

    @staticmethod
    def _unwrap(parsed: Any) -> Any:
        """A Subscriber response may be {IsZip, Hmac, Content}; return the data."""
        if isinstance(parsed, dict) and "Content" in parsed:
            raw = urlsafe_b64decode(parsed["Content"] + "===")
            if parsed.get("IsZip"):
                raw = gzip.decompress(raw)
            return json.loads(raw)
        return parsed

    @staticmethod
    def _raise_on_error(parsed: Any) -> None:
        if isinstance(parsed, dict) and parsed.get("Code"):
            raise DexcomFollowerError(parsed.get("Code"), parsed.get("Message"))

    def _call(self, endpoint: str, data: Any = None, enc: bool = False) -> Any:
        _status, parsed, _text = self._post(endpoint, data, enc)
        self._raise_on_error(parsed)
        return self._unwrap(parsed)

    # -- low-level endpoints ------------------------------------------------

    def register_device_key(self) -> Any:
        body = {
            "KeyRequest": {
                "AppId": APP_ID,
                "Password": self._password,
                "Key": self._device_key,
                "RequestId": str(uuid.uuid4()),
                "Timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "KeyHmac": self._hmac(self._device_key, self._accid + self._device_key),
            }
        }
        return self._call("/Subscriber/DeviceKeys", body, enc=True)

    def read_subscriber(self) -> Any:
        return self._call("/Subscriber/ReadSubscriber2")

    def read_events(self, subscription_syncs: list[dict]) -> Any:
        return self._call(
            "/Subscriber/ReadEvents",
            {"SubscriptionLastSyncTimestamps": subscription_syncs},
        )

    # -- high-level (defensive parsing; adjust once a live response exists) --

    @staticmethod
    def _find_subscriptions(obj: Any, out: list[dict]) -> None:
        """Recursively collect any object carrying a subscription id, with
        best-effort patient fields alongside it. Robust to unknown nesting."""
        if isinstance(obj, dict):
            keys = {k.lower(): k for k in obj}
            sid = keys.get("subscriptionid") or keys.get("id")
            if sid and isinstance(obj.get(sid), str):
                out.append(
                    {
                        "subscription_id": obj[sid],
                        "account_id": obj.get(keys.get("accountid", ""), None)
                        if "accountid" in keys
                        else None,
                        "first_name": obj.get(keys.get("firstname", ""), None)
                        if "firstname" in keys
                        else None,
                        "last_name": obj.get(keys.get("lastname", ""), None)
                        if "lastname" in keys
                        else None,
                    }
                )
            for value in obj.values():
                DexcomFollower._find_subscriptions(value, out)
        elif isinstance(obj, list):
            for item in obj:
                DexcomFollower._find_subscriptions(item, out)

    def get_subscriptions(self) -> list[dict]:
        """Return the patients this follower account can see, as
        [{subscription_id, account_id, first_name, last_name}, ...]."""
        data = self.read_subscriber()
        out: list[dict] = []
        self._find_subscriptions(data, out)
        # de-duplicate by subscription_id, keeping the richest record
        by_id: dict[str, dict] = {}
        for item in out:
            existing = by_id.get(item["subscription_id"], {})
            merged = {**existing, **{k: v for k, v in item.items() if v}}
            merged["subscription_id"] = item["subscription_id"]
            by_id[item["subscription_id"]] = merged
        return list(by_id.values())

    @staticmethod
    def _glucose_row(event: dict) -> dict:
        """Normalize one Glucose event from ReadEvents."""
        keys = {k.lower(): k for k in event}

        def g(name: str) -> Any:
            return event.get(keys.get(name, ""), None) if name in keys else None

        return {
            "reading_time": parse_timestamp(g("timestamp") or g("recordedtime")),
            "glucose_mg_dl": g("value"),
            "trend": g("trendarrow"),
            "trend_rate": g("trendrate"),
            "transmitter_id": g("txid"),
            "is_backfilled": g("isbackfilled"),
            "account_id": g("accountid"),
        }

    def get_glucose(self, subscription_id: str, since: datetime) -> list[dict]:
        """Return normalized glucose rows for one subscription since `since`."""
        sync = [
            {
                "SubscriptionId": subscription_id,
                "LastSyncTimestamps": {
                    "Glucose": since.astimezone(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                },
            }
        ]
        data = self.read_events(sync)
        rows: list[dict] = []
        # Expected: [{SubscriptionId, Events:{Glucose:[...]}}, ...]
        containers = data if isinstance(data, list) else [data]
        for container in containers:
            if not isinstance(container, dict):
                continue
            keys = {k.lower(): k for k in container}
            events = container.get(keys.get("events", ""), {}) if "events" in keys else {}
            glucose = []
            if isinstance(events, dict):
                ekeys = {k.lower(): k for k in events}
                glucose = events.get(ekeys.get("glucose", ""), []) if "glucose" in ekeys else []
            for event in glucose:
                if isinstance(event, dict):
                    row = self._glucose_row(event)
                    if row["reading_time"] is not None and row["glucose_mg_dl"] is not None:
                        rows.append(row)
        return rows
