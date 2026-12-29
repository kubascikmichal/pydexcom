# Capturing the Dexcom Follow app's subscriber account id (`accid`)

The follower uploader (`dexcom_follower_uploading.py`) can read a patient's CGM
data **as a follower**, so it needs no patient password and one account covers
several patients. Its request signing is already working — `Subscriber/DeviceKeys`
returns HTTP 200.

The one thing it still needs is the Follow app's **subscriber account id** (a
UUID) and its **subscriber password**. These are *not* your email/password:
Dexcom's Follow app creates them internally and never shows them in the UI or on
the account website. Deriving the id from the login via `AuthenticatePublisherAccount`
gives a *publisher-side* id, and reading with it returns
`CallerDoesNotHaveSubscriberAccount`. So the values have to be captured once
from the app's own network traffic.

This is a one-time, manual step on a phone. It is reverse-engineering of an
unofficial API on **your own account**; expect it to break whenever Dexcom
changes things. Prefer a **dedicated follower account** (not a phone you rely
on), because the uploader registers its own device key, which can disturb the
real Follow app's session on that account.

## What you are looking for

Both values appear in the app's traffic:

1. **The OAuth token exchange**
   `POST https://uam2.dexcom.com/identity/connect/token` (US: `uam1.dexcom.com`).
   The response/subsequent calls carry the subscriber **account id** and the
   generated **password** (both UUID-like).

2. **Any `Subscriber/*` request body** (e.g. `Subscriber/ReadEvents`).
   The body is `header.payload.signature` (three base64 parts split by `.`).
   Base64-decode the **first** part to get JSON containing `"AccId"` — that is
   the subscriber account id:
   ```bash
   echo 'eyJJc1ppcCI6MCwi...' | base64 -d   # -> {"AccId":"<uuid>","AppId":...,"Timestamp":...}
   ```

## How to capture (Android route — most practical)

The blocker is TLS certificate pinning; an ordinary proxy will not see the
traffic. On Android you can get past it without much fuss:

1. Use a rooted phone or an Android emulator (e.g. the Android Studio emulator
   with a Google-APIs — not Play — image, which is rootable via `adb root`).
2. Install **[HTTP Toolkit](https://httptoolkit.com/)** on your computer and use
   its one-click **Android via ADB** interception, or run
   **[mitmproxy](https://mitmproxy.org/)** and point the device/emulator at it.
3. Defeat pinning with one of:
   - **[apk-mitm](https://github.com/shroudedcode/apk-mitm)** to patch the
     Dexcom Follow APK so it trusts user certificates, then install the patched
     APK; or
   - **[Frida](https://frida.re/)** with a universal SSL-unpinning script on the
     running app.
4. Open **Dexcom Follow**, sign in as the follower, make sure it shows the
   patient's live data, then read the captured requests:
   - find the `uam2.dexcom.com/identity/connect/token` call, and/or
   - find a `…/Subscriber/ReadEvents` (or `ReadSubscriber2`) call and decode the
     first base64 segment of its body as above.

(iOS is harder: it needs a jailbreak to unpin. [Proxyman](https://proxyman.io/)
handles the proxying once pinning is defeated.)

## Plug the values in and run

Put them in a gitignored account file, e.g. `users/home-follower.json`:

```json
{
  "name": "home-follower",
  "region": "ous",
  "accid": "<the AccId UUID from the capture>",
  "password": "<the subscriber password UUID from the token exchange>"
}
```

Then:

```bash
# confirm it reads, without touching the database:
DEXCOM_FOLLOWER_ACCID=<accid> DEXCOM_FOLLOWER_PASSWORD=<password> \
  ./.venv/bin/python dexcom_follower_test.py --region ous --register-key

# once it lists subscriptions and glucose, run the uploader into dexcom_db:
./.venv/bin/python create_dexcom_schema.py
USER_FILES=users ./.venv/bin/python dexcom_follower_uploading.py
```

## If the response shapes differ

The `ReadSubscriber2` / `ReadEvents` parsing in `dexcom_follower.py`
(`get_subscriptions`, `_glucose_row`) is based on captured examples and has not
been verified against a live subscriber response. On the first successful run,
check the logged counts; if subscriptions or readings come back empty while the
raw response clearly has data, adjust the field names in those two functions to
match what your capture shows.
