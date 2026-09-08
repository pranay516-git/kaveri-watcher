"""
Kaveri on Wheels tanker-availability watcher, with user-controlled re-login.

Normal run: checks the available-capacities API. If tankers are available,
sends a Telegram alert.

If the login token has expired: the script does NOT auto-retry anything.
It sends one Telegram message saying the session expired and waits. The
user replies with the word "login" whenever it's convenient for them --
only then does the script trigger a fresh OTP. The user then replies with
the OTP digits, and the script verifies it, saves the new token, and
immediately reports the current booking status. If the OTP fails, the
script says so and goes back to waiting for another "login" command --
it never fires a new OTP by itself.

State (what stage we're in, and which Telegram messages we've already
processed) is kept in state.json, committed back to the repo between runs.
"""

import json
import os
import subprocess
import time
from datetime import datetime, timezone, timedelta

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

# States: "active", "waiting_for_login_command", "waiting_for_otp"

# After the user sends "login" (or after they send an OTP), actively
# watch Telegram for a little while in the same run, since they'll
# typically reply within a minute or two.
ACTIVE_POLL_SECONDS = 150
ACTIVE_POLL_INTERVAL_SECONDS = 15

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
    return {"status": "active", "last_update_id": 0}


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


def looks_like_login_command(text: str) -> bool:
    return "login" in text.strip().lower()


def describe_availability(token: str) -> str:
    """Runs one availability check and returns a human-readable status line."""
    resp = check_availability(token)
    if resp is None:
        return "couldn't reach the site to check right now."
    if resp.status_code != 200:
        return f"logged in, but the availability check itself returned status {resp.status_code}."
    try:
        body = resp.json()
    except ValueError:
        return "logged in, but got an unreadable response checking availability."
    data = body.get("data") or []
    if data:
        return f"tankers ARE available right now! Details: {data}"
    return "checked -- no tanker capacities available right now."


def find_matching_reply(since_update_id: int, matcher):
    """Scans Telegram updates for one matching the given predicate.
    Returns (matched_text_or_None, new_max_update_id)."""
    updates = get_telegram_replies(since_update_id)
    matched = None
    max_update_id = since_update_id
    for update in updates:
        max_update_id = max(max_update_id, update.get("update_id", 0))
        message = update.get("message", {})
        chat_id = str(message.get("chat", {}).get("id", ""))
        text = message.get("text", "")
        if chat_id == str(TELEGRAM_CHAT_ID) and matcher(text):
            matched = text.strip()
    return matched, max_update_id


def active_poll(state: dict, matcher, on_match) -> bool:
    """Polls Telegram every ACTIVE_POLL_INTERVAL_SECONDS for up to
    ACTIVE_POLL_SECONDS, calling on_match(text) the first time matcher
    succeeds. Returns True if on_match returned True (i.e. handled)."""
    elapsed = 0
    while elapsed <= ACTIVE_POLL_SECONDS:
        matched, state["last_update_id"] = find_matching_reply(state["last_update_id"], matcher)
        if matched and on_match(matched):
            return True
        time.sleep(ACTIVE_POLL_INTERVAL_SECONDS)
        elapsed += ACTIVE_POLL_INTERVAL_SECONDS
    return False


def handle_active(state: dict) -> None:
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
        print("Token expired/invalid. Notifying user, no auto-retry.")
        state["status"] = "waiting_for_login_command"
        save_state(state)
        git_commit_state()
        send_telegram(
            "Session expired. Reply 'login' whenever you're ready to "
            "continue checking -- I won't retry on my own until you do."
        )
        return

    if resp is not None:
        print(f"Unexpected status from availability check: {resp.status_code} {resp.text[:300]}")
    else:
        print("Availability check failed (network error).")


def handle_waiting_for_login_command(state: dict) -> None:
    matched, state["last_update_id"] = find_matching_reply(state["last_update_id"], looks_like_login_command)

    if not matched:
        print("Still waiting for the user to send 'login'. Nothing to do.")
        save_state(state)
        git_commit_state()
        return

    print("Login command received. Triggering OTP.")
    if not trigger_login():
        send_telegram("You said login, but the request to trigger an OTP failed. Please try again.")
        save_state(state)
        git_commit_state()
        return

    state["status"] = "waiting_for_otp"
    state["otp_requested_at"] = datetime.now(timezone.utc).timestamp()
    save_state(state)
    git_commit_state()
    send_telegram("OTP sent to your phone. Reply here with the 6-digit code as soon as you get it.")

    # Actively watch for the OTP reply for a couple of minutes right now,
    # since the user will likely have it within moments of this message.
    def on_otp(code: str) -> bool:
        new_token = verify_otp(code)
        if new_token:
            if update_github_secret("AUTH_TOKEN", new_token):
                status_line = describe_availability(new_token)
                send_telegram(f"Logged in successfully. {status_line}")
            else:
                send_telegram(
                    "Got a new token after your OTP, but failed to save it "
                    "to GitHub secrets. Please check the Actions log."
                )
            state["status"] = "active"
            state.pop("otp_requested_at", None)
            return True
        else:
            send_telegram(
                "That code didn't work (wrong or expired). Reply 'login' "
                "again whenever you're ready for a fresh one -- I won't "
                "auto-retry."
            )
            state["status"] = "waiting_for_login_command"
            state.pop("otp_requested_at", None)
            return True  # handled (even though it failed) -- stop polling

    handled = active_poll(state, looks_like_otp, on_otp)
    save_state(state)
    git_commit_state()
    if not handled:
        print("No OTP reply arrived during the active polling window.")


def handle_waiting_for_otp(state: dict) -> None:
    # We got here because a previous run triggered the OTP but didn't see
    # a reply within its active-polling window. Just check once more; if
    # nothing's there, wait for the next scheduled run (no auto re-fire).
    def on_otp(code: str) -> bool:
        new_token = verify_otp(code)
        if new_token:
            if update_github_secret("AUTH_TOKEN", new_token):
                status_line = describe_availability(new_token)
                send_telegram(f"Logged in successfully. {status_line}")
            else:
                send_telegram(
                    "Got a new token after your OTP, but failed to save it "
                    "to GitHub secrets. Please check the Actions log."
                )
            state["status"] = "active"
            state.pop("otp_requested_at", None)
            return True
        else:
            send_telegram(
                "That code didn't work (wrong or expired). Reply 'login' "
                "again whenever you're ready for a fresh one -- I won't "
                "auto-retry."
            )
            state["status"] = "waiting_for_login_command"
            state.pop("otp_requested_at", None)
            return True

    handled = active_poll(state, looks_like_otp, on_otp)
    save_state(state)
    git_commit_state()
    if not handled:
        print("Still no OTP reply. Will check again next run.")


def main():
    state = load_state()
    status = state.get("status", "active")

    if status == "waiting_for_login_command":
        handle_waiting_for_login_command(state)
    elif status == "waiting_for_otp":
        handle_waiting_for_otp(state)
    else:
        handle_active(state)


if __name__ == "__main__":
    main()
