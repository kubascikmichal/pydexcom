# Dexcom API v3 (OAuth) uploader — setup

This is the **automatic, Dexcom-sanctioned** path that returns data for **G7**
accounts. The legacy Share "Publisher" API (`dexcom_db_data_uploading.py`)
returns nothing for G7, and the follower/"Subscriber" API
(`dexcom_follower_uploading.py`) is blocked because the Follow app's internal
subscriber account id can't be extracted (see `FOLLOWER_ACCID_CAPTURE.md`). The
v3 API reads Dexcom's authoritative backend — the same store Clarity and the
Follow app show.

**Trade-off:** v3 data is *retrospective* (historically ~1–3 h behind real
time). Good for a history DB; not a live current-glucose readout.

## 1. Register a Dexcom developer app (one-time, you must do this)

1. Create an account at <https://developer.dexcom.com/>.
2. Create an app to get a **Client ID** and **Client Secret**.
3. Set a **Redirect URI** on the app — e.g. `http://localhost:3000/callback`.
   It must match `DEXCOM_REDIRECT_URI` in `.env` exactly.
4. For a **real** account you need Dexcom to grant **production access** (an
   approval step). You can build and test everything against the **sandbox**
   first — set `DEXCOM_ENV=SANDBOX`, no approval needed.

## 2. Configure `.env`

Copy `.env_example` to `.env` and fill the v3 block plus the shared DB vars:

```
DEXCOM_CLIENT_ID=...
DEXCOM_CLIENT_SECRET=...
DEXCOM_REDIRECT_URI=http://localhost:3000/callback
DEXCOM_ENV=SANDBOX        # then US | EU | JP once approved for production
```

## 3. Create the schema

```
.venv/bin/python create_dexcom_schema.py
```

## 4. Authorise each patient once (browser)

```
.venv/bin/python dexcom_oauth_authorize.py michal
```

This opens the Dexcom consent page, catches the redirect, and writes the
refresh token to `users/michal.json` (gitignored). In **sandbox** the consent
page lists simulated users — pick **User7 (G7 Mobile App)**, no password.

On a **headless/remote** host add `--manual`: it prints the URL for you to open
elsewhere, then you paste the redirect URL back.

## 5. Run the uploader

```
.venv/bin/python dexcom_oauth_uploading.py
```

It refreshes each account's access token, reads a rolling 24 h window every
`POLL_INTERVAL_SECONDS`, and inserts into `dexcom.cgm_reading` with
`source='v3'` (dedup via `ON CONFLICT`). Dexcom rotates the refresh token on
every poll; the uploader rewrites `users/<name>.json` each time. If a token is
rejected (`invalid_grant`), re-run step 4 for that account.

For a service, install `systemd/dexcom-oauth-uploader.service`.
