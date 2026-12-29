"""Thin client for the *official* Dexcom API v3 (OAuth 2.0).

Unlike the Share "Publisher" API (pydexcom, dexcom_db_data_uploading.py) and the
Share "Subscriber"/follower API (dexcom_follower.py), this talks to Dexcom's
sanctioned developer API at api.dexcom.com / api.dexcom.eu / api.dexcom.jp (and
the sandbox). It reads Dexcom's authoritative backend - the same store Clarity
and the Follow app show - so it returns data for G7 accounts, which the legacy
Share Publisher API does not.

Trade-offs of this path:
  * Data is retrospective (historically ~1-3h behind real time). Fine for a
    history DB, not for a live current-glucose readout.
  * It needs a registered Dexcom developer app (client id + secret) from
    https://developer.dexcom.com/ and, for real (non-sandbox) accounts,
    Dexcom-granted production access.
  * The patient authorises once in a browser; we keep the refresh token and
    poll automatically from then on (see dexcom_oauth_authorize.py).

Request shapes follow the official sample srayanki-dexcom/dexcom-api-sample-node:
  login    GET  {base}/v3/oauth2/login?client_id&redirect_uri&response_type=code&scope=offline_access&state
  token    POST {base}/v3/oauth2/token  (authorization_code / refresh_token)
  egvs     GET  {base}/v3/users/self/egvs?startDate=&endDate=  (UTC, max 30-day window)
"""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlencode

import requests


# Per-environment API host. DEXCOM_ENV in .env selects one (default SANDBOX).
BASE_URLS = {
    "SANDBOX": "https://sandbox-api.dexcom.com",
    "US": "https://api.dexcom.com",
    "EU": "https://api.dexcom.eu",
    "JP": "https://api.dexcom.jp",
}

# offline_access is what yields a refresh token; it also grants data read on the
# Dexcom v3 API (the official sample reads egvs/events/alerts with this alone).
DEFAULT_SCOPE = "offline_access"

# v3 wants naive UTC timestamps "YYYY-MM-DDThh:mm:ss" and caps the window at 30
# days. We poll a rolling window well under that.
V3_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"

HTTP_TIMEOUT = 30


def base_url(env: str) -> str:
    """Resolve the API host for an environment name (case-insensitive)."""
    try:
        return BASE_URLS[(env or "SANDBOX").upper()]
    except KeyError:
        raise ValueError(
            f"Unknown DEXCOM_ENV {env!r}; expected one of {', '.join(BASE_URLS)}"
        )


def format_v3_time(moment: datetime) -> str:
    """Format a datetime as the naive-UTC string the v3 API expects."""
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime(V3_TIME_FORMAT)


def build_authorize_url(env, client_id, redirect_uri, state, scope=DEFAULT_SCOPE):
    """Build the browser URL the patient visits once to grant access."""
    query = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": scope,
            "state": state,
        }
    )
    return f"{base_url(env)}/v3/oauth2/login?{query}"


def _post_token(env, data):
    response = requests.post(
        f"{base_url(env)}/v3/oauth2/token",
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=HTTP_TIMEOUT,
    )
    response.raise_for_status()
    return response.json()


def exchange_code(env, client_id, client_secret, code, redirect_uri):
    """Swap the one-time authorization code for access + refresh tokens."""
    return _post_token(
        env,
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
        },
    )


def refresh_access_token(env, client_id, client_secret, refresh_token):
    """Get a fresh access token (and a rotated refresh token) from a refresh token.

    Dexcom rotates the refresh token on each use, so callers MUST persist the
    new refresh_token from the response.
    """
    return _post_token(
        env,
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        },
    )


def get_egvs(env, access_token, start: datetime, end: datetime):
    """Fetch estimated glucose values in [start, end]. Returns the raw dict.

    The payload is {"records": [...], "unit": "mg/dL" | "mmol/L", ...}; each
    record carries systemTime (UTC), displayTime (local), value, trend,
    trendRate, transmitterId, transmitterGeneration, ...
    """
    query = urlencode(
        {"startDate": format_v3_time(start), "endDate": format_v3_time(end)}
    )
    response = requests.get(
        f"{base_url(env)}/v3/users/self/egvs?{query}",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=HTTP_TIMEOUT,
    )
    response.raise_for_status()
    return response.json()
