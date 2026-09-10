"""
Kaveri on Wheels tanker-availability watcher -- message-driven version.

Runs in one of two modes:

1. Scheduled run (no TRIGGER_MESSAGE set): does one passive availability
   check, logs any open/close transition quietly, and -- if the token has
   died -- sends exactly ONE "session expired" message and stops. No
   retries, no repeated pings.

2. Message-triggered run (TRIGGER_MESSAGE set by the Cloudflare Worker the
   instant the user sends a Telegram message): processes that one command
   (login / an OTP code / status / report / start monitor / stop monitor)
   and replies immediately.

"stop monitor" / "start monitor" are handled by the Worker actually
disabling/enabling this GitHub Actions workflow -- so while stopped,
scheduled runs genuinely do not fire at all.
"""

import json
import os
import subprocess
from collections import defaultdict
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
GITHUB_REPOSITORY = os.environ["GITHUB_REPOSITORY"]
TRIGGER_MESSAGE = os.environ.get("TRIGGER_MESSAGE", "").strip()

STATE_FILE = "state.json"
TRANSITIONS_FILE = "transitions_log.jsonl"
IST = timezone(timedelta(hours=5, minutes=30))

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


def default_state():
    return {"status": "active", "last_known_availability": None}


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            loaded = json.load(f)
        merged = default_state()
        merged.update(loaded)
        return merged
    return default_state()


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f)
    subprocess.run(["git", "config", "user.email", "actions@github.com"], check=False)
    subprocess.run(["git", "config", "user.name", "kaveri-watcher-bot"], check=False)
    files_to_add = [p for p in (STATE_FILE, TRANSITIONS_FILE) if os.path.exists(p)]
    if files_to_add:
        subprocess.run(["git", "add"] + files_to_add, check=False)
    result = subprocess.run(["git", "commit", "-m", "Update watcher state [skip ci]"], check=False)
    if result.returncode == 0:
        subprocess.run(["git", "push"], check=False)


def send_telegram(message: str) -> None:
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        requests.post(url, data={"chat_id": TELEGRAM_CHAT_ID, "text": message}, timeout=15)
    except requests.RequestException as e:
        print(f"Failed to send Telegram message: {e}")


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


def log_transition(new_status: str) -> None:
    entry = {"ts": datetime.now(timezone.utc).isoformat(), "status": new_status}
    with open(TRANSITIONS_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")


def generate_report() -> str:
    if not os.path.exists(TRANSITIONS_FILE):
        return "No availability changes logged yet -- nothing to report."
    entries = []
    with open(TRANSITIONS_FILE) as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    if not entries:
        return "No availability changes logged yet -- nothing to report."

    events = [(datetime.fromisoformat(e["ts"]).astimezone(IST), e["status"]) for e in entries]
    first_date = events[0][0].strftime("%d %b %Y")
    last_date = events[-1][0].strftime("%d %b %Y")

    windows = []
    pending_open = None
    for dt, status in events:
        if status == "available":
            pending_open = dt
        elif status == "unavailable" and pending_open is not None:
            windows.append((pending_open, dt))
            pending_open = None
    still_open_since = pending_open

    by_day = defaultdict(list)
    for start, end in windows:
        day_key = start.strftime("%a %d %b %Y")
        duration_min = int((end - start).total_seconds() // 60)
        by_day[day_key].append(f"{start.strftime('%I:%M %p')} to {end.strftime('%I:%M %p')} ({duration_min} min)")

    lines = [f"Availability report (logged {first_date} to {last_date}):", ""]
    if by_day:
        for day_key in sorted(by_day.keys(), key=lambda d: datetime.strptime(d, "%a %d %b %Y")):
            lines.append(day_key + ":")
            for w in by_day[day_key]:
                lines.append(f"  - {w}")
            lines.append("")
    else:
        lines.append("No completed open/close windows yet.")

    if still_open_since is not None:
        lines.append(f"Currently open since {still_open_since.strftime('%a %d %b %Y, %I:%M %p')} IST (as of last check).")

    return "\n".join(lines).strip()


def describe_availability(token: str) -> str:
    resp = check_availability(token)
    if resp is None:
        return "couldn't reach the site to check right now."
    if resp.status_code in (401, 403):
        return "session is expired. Reply 'login' whenever you're ready."
    if resp.status_code != 200:
        return f"got an unexpected status ({resp.status_code}) checking availability."
    try:
        body = resp.json()
    except ValueError:
        return "got an unreadable response checking availability."
    data = body.get("data") or []
    if data:
        return f"tankers ARE available right now! Details: {data}"
    return "no tanker capacities available right now."


def do_passive_check(state: dict) -> None:
    resp = check_availability(AUTH_TOKEN)

    if resp is not None and resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            body = {}
        data = body.get("data") or []
        new_status = "available" if data else "unavailable"
        last_status = state.get("last_known_availability")

        if last_status is not None and new_status != last_status:
            log_transition(new_status)
        if new_status != last_status:
            state["last_known_availability"] = new_status
            save_state(state)

        print(f"Checked: {new_status}. (No auto-alert -- ask 'status' or 'report'.)")
        return

    if resp is not None and resp.status_code in (401, 403):
        if state.get("status") != "waiting_for_login_command":
            print("Token expired/invalid. Notifying user once, no auto-retry.")
            state["status"] = "waiting_for_login_command"
            save_state(state)
            send_telegram(
                "Session expired. Reply 'login' whenever you're ready to "
                "continue -- I won't message you again about this until you do."
            )
        else:
            print("Still expired, already notified once. Not messaging again.")
        return

    if resp is not None:
        print(f"Unexpected status from availability check: {resp.status_code} {resp.text[:300]}")
    else:
        print("Availability check failed (network error).")


def handle_message(state: dict, text: str) -> None:
    lowered = text.strip().lower()

    if lowered == "login":
        print("Login command received. Triggering OTP.")
        if trigger_login():
            state["status"] = "waiting_for_otp"
            save_state(state)
            send_telegram("OTP sent to your phone. Reply here with the 6-digit code as soon as you get it.")
        else:
            send_telegram("Tried to trigger login but the request failed. Please try 'login' again.")
        return

    if looks_like_otp(lowered):
        new_token = verify_otp(text.strip())
        if new_token:
            if update_github_secret("AUTH_TOKEN", new_token):
                send_telegram(f"Logged in successfully. Status: {describe_availability(new_token)}")
            else:
                send_telegram(
                    "Got a new token after your OTP, but failed to save it "
                    "to GitHub secrets. Please check the Actions log."
                )
            state["status"] = "active"
            save_state(state)
        else:
            send_telegram(
                "That code didn't work (wrong or expired). Reply 'login' "
                "again whenever you're ready for a fresh one."
            )
        return

    if lowered == "status":
        send_telegram(f"Status check: {describe_availability(AUTH_TOKEN)}")
        return

    if lowered == "report":
        send_telegram(generate_report())
        return

    if lowered in ("start monitor", "start monitoring", "start"):
        send_telegram("Monitoring started. Checking now...")
        do_passive_check(state)
        return

    if lowered in ("stop monitor", "stop monitoring", "stop"):
        send_telegram("Monitoring stopped. I won't check the site again until you send 'start monitor'.")
        return

    print(f"Unrecognized message, ignoring: {text!r}")


def main():
    state = load_state()
    if TRIGGER_MESSAGE:
        handle_message(state, TRIGGER_MESSAGE)
    else:
        do_passive_check(state)


if __name__ == "__main__":
    main()
