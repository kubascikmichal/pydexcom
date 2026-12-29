"""One-time browser authorisation for the Dexcom API v3 OAuth uploader.

Run this ONCE per patient account. It opens the Dexcom login/consent page,
catches the redirect, swaps the authorization code for tokens, and writes the
(long-lived) refresh token into a users/<name>.json file that
dexcom_oauth_uploading.py then polls automatically - no further browser steps.

    python dexcom_oauth_authorize.py michal

Reads CLIENT_ID / CLIENT_SECRET / REDIRECT_URI / DEXCOM_ENV from .env (the dev
app credentials from https://developer.dexcom.com/). REDIRECT_URI must match the
one registered in the Dexcom portal exactly; its host:port is where this script
listens for the callback (default http://localhost:3000/callback).

Sandbox: set DEXCOM_ENV=SANDBOX. The consent page then lists simulated users
(User7 = G7 Mobile App) and needs no password - pick one to prove the flow.

Remote/headless machine (no browser on this host): add --manual. The script
prints the URL for you to open elsewhere, then you paste the full redirect URL
(or just the code) back in.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from dotenv import load_dotenv

import dexcom_oauth


def _require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise SystemExit(
            f"{name} is not set in .env - add your Dexcom developer app settings "
            f"(see .env_example)."
        )
    return value


def _write_account(users_dir: str, name: str, env: str, token_response: dict) -> Path:
    path = Path(users_dir) / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)

    existing = {}
    if path.exists():
        existing = json.loads(path.read_text())

    existing.update(
        {
            "name": name,
            "env": env,
            "refresh_token": token_response["refresh_token"],
        }
    )
    path.write_text(json.dumps(existing, indent=2) + "\n")
    return path


def _authorize_via_local_server(env, client_id, client_secret, redirect_uri):
    """Spin a one-shot localhost server to catch the OAuth callback."""
    parsed = urlparse(redirect_uri)
    host = parsed.hostname or "localhost"
    port = parsed.port or 80
    callback_path = parsed.path or "/"

    state = secrets.token_urlsafe(16)
    captured: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (http.server API)
            request = urlparse(self.path)
            if request.path != callback_path:
                self.send_response(404)
                self.end_headers()
                return
            params = parse_qs(request.query)
            captured["code"] = (params.get("code") or [None])[0]
            captured["state"] = (params.get("state") or [None])[0]
            captured["error"] = (params.get("error") or [None])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b"<html><body><h2>Dexcom authorisation received.</h2>"
                b"<p>You can close this tab and return to the terminal.</p>"
                b"</body></html>"
            )

        def log_message(self, *_args):  # silence per-request logging
            pass

    authorize_url = dexcom_oauth.build_authorize_url(
        env, client_id, redirect_uri, state
    )
    print("Opening the Dexcom authorisation page in your browser:")
    print(f"  {authorize_url}")
    print(f"Listening for the callback on {host}:{port}{callback_path} ...")

    server = HTTPServer((host, port), Handler)
    try:
        webbrowser.open(authorize_url)
    except Exception:
        pass
    # Serve requests until we have captured the callback (ignore favicon etc).
    while "code" not in captured and "error" not in captured:
        server.handle_request()
    server.server_close()

    if captured.get("error"):
        raise SystemExit(f"Authorisation failed: {captured['error']}")
    if captured.get("state") != state:
        raise SystemExit("State mismatch - aborting (possible CSRF).")
    return captured["code"]


def _authorize_manual(env, client_id, redirect_uri):
    """Headless fallback: print the URL, read the pasted redirect back."""
    state = secrets.token_urlsafe(16)
    authorize_url = dexcom_oauth.build_authorize_url(
        env, client_id, redirect_uri, state
    )
    print("Open this URL in a browser, authorise, then copy the URL you are")
    print("redirected to (it contains ?code=...):\n")
    print(f"  {authorize_url}\n")
    pasted = input("Paste the full redirect URL (or just the code): ").strip()

    if pasted.startswith("http"):
        params = parse_qs(urlparse(pasted).query)
        returned_state = (params.get("state") or [None])[0]
        if returned_state and returned_state != state:
            raise SystemExit("State mismatch - aborting (possible CSRF).")
        code = (params.get("code") or [None])[0]
    else:
        code = pasted
    if not code:
        raise SystemExit("No authorization code found in what you pasted.")
    return code


def main():
    load_dotenv(str(Path(__file__).with_name(".env")))

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "name",
        help="account label; tokens are written to <USER_FILES>/<name>.json",
    )
    parser.add_argument(
        "--manual",
        action="store_true",
        help="headless mode: print the URL and read the pasted redirect back",
    )
    args = parser.parse_args()

    env = os.getenv("DEXCOM_ENV", "SANDBOX")
    client_id = _require_env("DEXCOM_CLIENT_ID")
    client_secret = _require_env("DEXCOM_CLIENT_SECRET")
    redirect_uri = _require_env("DEXCOM_REDIRECT_URI")
    users_dir = os.getenv("USER_FILES", "users")

    if args.manual:
        code = _authorize_manual(env, client_id, redirect_uri)
    else:
        code = _authorize_via_local_server(
            env, client_id, client_secret, redirect_uri
        )

    token_response = dexcom_oauth.exchange_code(
        env, client_id, client_secret, code, redirect_uri
    )
    if "refresh_token" not in token_response:
        raise SystemExit(
            "Token response had no refresh_token - was scope=offline_access granted? "
            f"Response keys: {sorted(token_response)}"
        )

    path = _write_account(users_dir, args.name, env, token_response)
    print(f"\nSaved refresh token to {path}")
    print("You can now run dexcom_oauth_uploading.py to poll automatically.")


if __name__ == "__main__":
    main()
