"""
Kaveri on Wheels tanker-availability watcher, with automated re-login.

Normal run: checks the available-capacities API. If tankers are available,
sends a Telegram alert.

If the login token has expired: automatically triggers a fresh login
(which sends a real OTP to the user's phone), asks the user for that OTP
via Telegram, and once they reply, verifies it and writes the new access
token straight into this repo's GitHub Actions secret -- no laptop or
DevTools needed at any point.

State (whether we're mid-relogin, and which Telegram messages we've
already processed) is kept in state.json, committed back to the repo
between runs.
"""

import json
import os
import subprocess
from datetime import datetime, timezone

import requests
import urllib3
from nacl import encoding, public

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

API_BASE = "https://kaverionwheels.bwssb.gov.in/api"
AVAILABLE_URL = f"{API_BASE}/tanker/available-capacities"
LOGIN_URL = f"{API_BASE}/login/user"
VERIFY_OTP_URL = f"{API_BASE}/login/verify-login-with-otp"

PHONE_NUMBER = os.environ["PHONE_NUMBER"]
PASSWORD = os.environ["PASSWORD"]
COOKIE = os.environ["COOKIE"]
AUTH_TOKEN = os.environ.get("AUTH_TOKEN", "")
TELEGRAM_BOT_TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
TELEGRAM_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]
GH_PAT = os.environ["GH_PAT"]
GITHUB_REPOSITORY = os.environ["GITHUB_REPOSITORY"]  # auto-provided by Actions

STATE_FILE = "state.json"
OTP_WAIT_TIMEOUT_SECONDS = 1800  # nudge the user if no reply after 30 min

HEADERS_COMMON = {
    "Accept": "application/json, text/plain, */*",
    "Content-Type": "application/json",
    "Cookie": COOKIE,
    "Origin": "https://kaverionwheels.bwssb.gov.in",
    "Referer": "https://kaverionwheels.bwssb.gov.in/",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"
    ),
}


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"waiting_for_otp": False, "otp_requested_at": None, "last_update_id": 0}


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f)


def git_commit_state():
    subprocess.run(["git", "config", "user.email", "actions@github.com"], check=False)
    subprocess.run(["git", "config", "user.name", "kaveri-watcher-bot"], check=False)
    subprocess.run(["git", "add", STATE_FILE], check=False)
    result = subprocess.run(["git", "commit", "-m", "Update watcher state [skip ci]"], check=False)
    if result.returncode == 0:
        subprocess.run(["git", "push"], check=False)


def send_telegram(message: str) -> None:
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        requests.post(url, data={"chat_id": TELEGRAM_CHAT_ID, "text": message}, timeout=15)
    except requests.RequestException as e:
        print(f"Failed to send Telegram message: {e}")


def get_telegram_replies(since_update_id: int):
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getUpdates"
    try:
        resp = requests.get(url, params={"offset": since_update_id + 1}, timeout=15)
        resp.raise_for_status()
        return resp.json().get("result", [])
    except requests.RequestException as e:
        print(f"Failed to fetch Telegram updates: {e}")
        return []


def update_github_secret(secret_name: str, secret_value: str) -> bool:
    """Encrypts and writes a repo secret using the GitHub REST API."""
    headers = {"Authorization": f"Bearer {GH_PAT}", "Accept": "application/vnd.github+json"}

    key_resp = requests.get(
        f"https://api.github.com/repos/{GITHUB_REPOSITORY}/actions/secrets/public-key",
        headers=headers, timeout=15,
    )
    if key_resp.status_code != 200:
        print(f"Failed to get public key: {key_resp.status_code} {key_resp.text}")
        return False

    key_data = key_resp.json()
    public_key = public.PublicKey(key_data["key"].encode("utf-8"), encoding.Base64Encoder())
    sealed_box = public.SealedBox(public_key)
    encrypted = sealed_box.encrypt(secret_value.encode("utf-8"))
    encrypted_value = encoding.Base64Encoder().encode(encrypted).decode("utf-8")

    put_resp = requests.put(
        f"https://api.github.com/repos/{GITHUB_REPOSITORY}/actions/secrets/{secret_name}",
        headers=headers,
        json={"encrypted_value": encrypted_value, "key_id": key_data["key_id"]},
        timeout=15,
    )
    if put_resp.status_code not in (201, 204):
        print(f"Failed to update secret {secret_name}: {put_resp.status_code} {put_resp.text}")
        return False
    return True


def check_availability(token: str):
    headers = dict(HEADERS_COMMON)
    headers["Authorization"] = f"Bearer {token}"
    try:
        return requests.get(
            AVAILABLE_URL, headers=headers, params={"phoneNumber": PHONE_NUMBER},
            timeout=20, verify=False,
        )
    except requests.RequestException as e:
        print(f"Availability request failed: {e}")
        return None


def trigger_login() -> bool:
    """Sends phone+password, which makes BWSSB fire a real OTP to the phone."""
    payload = {"userId": PHONE_NUMBER, "password": PASSWORD}
    try:
        resp = requests.post(LOGIN_URL, headers=HEADERS_COMMON, json=payload, timeout=20, verify=False)
        print(f"Login trigger status: {resp.status_code} {resp.text[:300]}")
        return resp.status_code == 200
    except requests.RequestException as e:
        print(f"Login trigger failed: {e}")
        return False


def verify_otp(otp: str):
    payload = {"phoneNumber": PHONE_NUMBER, "otp": otp}
    try:
        resp = requests.post(VERIFY_OTP_URL, headers=HEADERS_COMMON, json=payload, timeout=20, verify=False)
    except requests.RequestException as e:
        print(f"OTP verify failed: {e}")
        return None
    if resp.status_code != 200:
        print(f"OTP verify bad status {resp.status_code}: {resp.text[:300]}")
        return None
    try:
        body = resp.json()
    except ValueError:
        return None
    if body.get("status") != "SUCCESS":
        print(f"OTP verify unsuccessful: {body}")
        return None
    return body["data"]["accessToken"]


def looks_like_otp(text: str) -> bool:
    text = text.strip()
    return text.isdigit() and 4 <= len(text) <= 8


def handle_waiting_for_otp(state: dict) -> None:
    updates = get_telegram_replies(state.get("last_update_id", 0))
    otp_code = None
    max_update_id = state.get("last_update_id", 0)

    for update in updates:
        max_update_id = max(max_update_id, update.get("update_id", 0))
        message = update.get("message", {})
        chat_id = str(message.get("chat", {}).get("id", ""))
        text = message.get("text", "")
        if chat_id == str(TELEGRAM_CHAT_ID) and looks_like_otp(text):
            otp_code = text.strip()

    state["last_update_id"] = max_update_id

    if otp_code:
        new_token = verify_otp(otp_code)
        if new_token:
            if update_github_secret("AUTH_TOKEN", new_token):
                send_telegram("Logged in successfully. Checker has resumed.")
            else:
                send_telegram(
                    "Got a new token after your OTP, but failed to save it to "
                    "GitHub secrets. Please check the Actions log."
                )
            state["waiting_for_otp"] = False
            state["otp_requested_at"] = None
        else:
            send_telegram(
                "That code didn't work for login. Please check the site and "
                "reply with the correct OTP, or wait for a fresh one."
            )
    else:
        requested_at = state.get("otp_requested_at")
        if requested_at and (datetime.now(timezone.utc).timestamp() - requested_at) > OTP_WAIT_TIMEOUT_SECONDS:
            send_telegram(
                "Still waiting on the OTP from 30+ minutes ago. Reply with the "
                "6-digit code when you can, or check if the SMS arrived."
            )
        print("Waiting for OTP reply, nothing to do this run.")

    save_state(state)
    git_commit_state()


def handle_normal_check(state: dict) -> None:
    resp = check_availability(AUTH_TOKEN)

    if resp is not None and resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            body = {}
        data = body.get("data") or []
        if data:
            send_telegram(
                "\U0001f6b0 Tanker slots are OPEN on Kaveri on Wheels right now! "
                f"Go book: https://kaverionwheels.bwssb.gov.in/#/create-order\n\nDetails: {data}"
            )
            print("ALERT SENT: slots available.")
        else:
            print("No slots available right now. Nothing to do.")
        return

    if resp is not None and resp.status_code in (401, 403):
        print("Token expired/invalid. Triggering login + OTP.")
        if trigger_login():
            state["waiting_for_otp"] = True
            state["otp_requested_at"] = datetime.now(timezone.utc).timestamp()
            save_state(state)
            git_commit_state()
            send_telegram(
                "Your Kaveri on Wheels login expired. I've triggered a new "
                "login -- an OTP should be on its way to your phone. Reply "
                "here with just the 6-digit code when you get it."
            )
        else:
            send_telegram(
                "Your login expired and the automatic re-login attempt "
                "failed. You may need to refresh the token manually this time."
            )
        return

    if resp is not None:
        print(f"Unexpected status from availability check: {resp.status_code} {resp.text[:300]}")
    else:
        print("Availability check failed (network error).")


def main():
    state = load_state()
    if state.get("waiting_for_otp"):
        handle_waiting_for_otp(state)
    else:
        handle_normal_check(state)


if __name__ == "__main__":
    main()
