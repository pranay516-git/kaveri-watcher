"""
Kaveri on Wheels tanker-availability watcher.

Commands (send any time on Telegram, regardless of current state):
  "start monitor" -> resumes background checking.
  "stop monitor"  -> pauses everything. No site calls happen at all while
                      stopped; the only thing checked for is "start monitor".
                      A "login" attempt while stopped gets a message telling
                      you to start monitoring first.
  "login"         -> (only works while monitoring is on) triggers a fresh
                      OTP immediately. Reply with the 6-digit code when you
                      get it and it verifies, saves the new token, and
                      reports current status.
  "status"        -> live availability check right now, reported back.
  "report"        -> the full logged history of open/close timestamps.

Automatic "slots are open" alerts only fire during the dense checking
window (00:00-08:30 IST), and are throttled to at most once every 30
minutes while it stays open. Outside that window, changes are still
logged quietly in the background but never pushed -- only "status" or
"report" will tell you about them.

State and the transitions log are committed back to the repo between runs.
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
GITHUB_REPOSITORY = os.environ["GITHUB_REPOSITORY"]

STATE_FILE = "state.json"
TRANSITIONS_FILE = "transitions_log.jsonl"
IST = timezone(timedelta(hours=5, minutes=30))
DENSE_WINDOW_END_MINUTES = 8 * 60 + 30  # 8:30 AM IST
ALERT_THROTTLE_SECONDS = 1800  # 30 minutes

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


def default_state():
    return {
        "monitoring": True,
        "status": "active",
        "last_update_id": 0,
        "last_known_availability": None,
        "last_alert_sent_at": None,
    }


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


def git_commit_state():
    subprocess.run(["git", "config", "user.email", "actions@github.com"], check=False)
    subprocess.run(["git", "config", "user.name", "kaveri-watcher-bot"], check=False)
    files_to_add = [f for f in (STATE_FILE, TRANSITIONS_FILE) if os.path.exists(f)]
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


def looks_like(word):
    def matcher(text: str) -> bool:
        return text.strip().lower() == word
    return matcher


looks_like_login_command = looks_like("login")
looks_like_status_command = looks_like("status")
looks_like_report_command = looks_like("report")


def looks_like_stop_command(text: str) -> bool:
    return text.strip().lower() in {"stop monitor", "stop monitoring", "stop"}


def looks_like_start_command(text: str) -> bool:
    return text.strip().lower() in {"start monitor", "start monitoring", "start"}


def in_dense_window(dt_utc: datetime) -> bool:
    dt_ist = dt_utc.astimezone(IST)
    minutes = dt_ist.hour * 60 + dt_ist.minute
    return minutes < DENSE_WINDOW_END_MINUTES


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

    lines = [f"Availability pattern log ({len(entries)} changes recorded):", ""]
    for entry in entries[-80:]:
        dt_utc = datetime.fromisoformat(entry["ts"])
        dt_ist = dt_utc.astimezone(IST)
        label = "OPENED" if entry["status"] == "available" else "closed"
        lines.append(f"{dt_ist.strftime('%a %d %b, %I:%M %p')} IST - {label}")

    return "\n".join(lines)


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


def find_matching_reply(since_update_id: int, matcher):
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
    elapsed = 0
    while elapsed <= ACTIVE_POLL_SECONDS:
        matched, state["last_update_id"] = find_matching_reply(state["last_update_id"], matcher)
        if matched and on_match(matched):
            return True
        time.sleep(ACTIVE_POLL_INTERVAL_SECONDS)
        elapsed += ACTIVE_POLL_INTERVAL_SECONDS
    return False


def handle_stop_command(state: dict) -> bool:
    matched, new_id = find_matching_reply(state.get("last_update_id", 0), looks_like_stop_command)
    if not matched:
        return False
    state["last_update_id"] = new_id
    state["monitoring"] = False
    send_telegram(
        "Monitoring stopped. I won't check the site or process logins "
        "until you send 'start monitor'. ('status' and 'report' still work.)"
    )
    save_state(state)
    git_commit_state()
    return True


def handle_start_command(state: dict) -> bool:
    matched, new_id = find_matching_reply(state.get("last_update_id", 0), looks_like_start_command)
    if not matched:
        return False
    state["last_update_id"] = new_id
    state["monitoring"] = True
    send_telegram("Monitoring started. Checking now...")
    save_state(state)
    git_commit_state()
    return True


def handle_report_command(state: dict) -> bool:
    matched, new_id = find_matching_reply(state.get("last_update_id", 0), looks_like_report_command)
    if not matched:
        return False
    state["last_update_id"] = new_id
    send_telegram(generate_report())
    save_state(state)
    git_commit_state()
    return True


def handle_status_command(state: dict) -> bool:
    matched, new_id = find_matching_reply(state.get("last_update_id", 0), looks_like_status_command)
    if not matched:
        return False
    state["last_update_id"] = new_id
    send_telegram(f"Status check: {describe_availability(AUTH_TOKEN)}")
    save_state(state)
    git_commit_state()
    return True


def handle_login_blocked_while_stopped(state: dict) -> None:
    matched, new_id = find_matching_reply(state.get("last_update_id", 0), looks_like_login_command)
    if matched:
        state["last_update_id"] = new_id
        send_telegram("Monitoring is stopped. Reply 'start monitor' first, then 'login'.")
        save_state(state)
        git_commit_state()
    else:
        print("Monitoring is stopped. Nothing to do.")


def handle_active(state: dict) -> None:
    resp = check_availability(AUTH_TOKEN)

    if resp is not None and resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            body = {}
        data = body.get("data") or []
        currently_available = bool(data)
        new_status = "available" if currently_available else "unavailable"
        last_status = state.get("last_known_availability")
        just_opened = last_status is not None and new_status == "available" and last_status != "available"
        changed = False

        if last_status is not None and new_status != last_status:
            log_transition(new_status)
        if new_status != last_status:
            state["last_known_availability"] = new_status
            changed = True

        now = datetime.now(timezone.utc)
        dense = in_dense_window(now)
        should_alert = False
        if currently_available and dense:
            last_alert_at = state.get("last_alert_sent_at")
            if just_opened or not last_alert_at or (now.timestamp() - last_alert_at) >= ALERT_THROTTLE_SECONDS:
                should_alert = True

        if should_alert:
            send_telegram(
                "\U0001f6b0 Tanker slots are OPEN on Kaveri on Wheels right now! "
                f"Go book: https://kaverionwheels.bwssb.gov.in/#/create-order\n\nDetails: {data}"
            )
            state["last_alert_sent_at"] = now.timestamp()
            changed = True
            print("ALERT SENT: slots available.")
        else:
            print(f"No alert this run (available={currently_available}, dense_window={dense}).")

        if changed:
            save_state(state)
            git_commit_state()
        return

    if resp is not None and resp.status_code in (401, 403):
        print("Token expired/invalid. Notifying user, no auto-retry.")
        state["status"] = "waiting_for_login_command"
        save_state(state)
        git_commit_state()
        send_telegram(
            "Session expired. Reply 'login' whenever you're ready to "
            "continue checking -- I won't retry on my own until you do. "
            "(You can also send 'status' or 'report' any time.)"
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
    save_state(state)
    git_commit_state()
    send_telegram("OTP sent to your phone. Reply here with the 6-digit code as soon as you get it.")

    handled = active_poll(state, looks_like_otp, lambda code: _try_otp(code, state))
    save_state(state)
    git_commit_state()
    if not handled:
        print("No OTP reply arrived during the active polling window.")


def handle_waiting_for_otp(state: dict) -> None:
    handled = active_poll(state, looks_like_otp, lambda code: _try_otp(code, state))
    save_state(state)
    git_commit_state()
    if not handled:
        print("Still no OTP reply. Will check again next run.")


def _try_otp(code: str, state: dict) -> bool:
    new_token = verify_otp(code)
    if new_token:
        if update_github_secret("AUTH_TOKEN", new_token):
            status_line = describe_availability(new_token)
            send_telegram(f"Logged in successfully. Status: {status_line}")
        else:
            send_telegram(
                "Got a new token after your OTP, but failed to save it to "
                "GitHub secrets. Please check the Actions log."
            )
        state["status"] = "active"
    else:
        send_telegram(
            "That code didn't work (wrong or expired). Reply 'login' again "
            "whenever you're ready for a fresh one -- I won't auto-retry."
        )
        state["status"] = "waiting_for_login_command"
    return True


def main():
    state = load_state()

    if handle_stop_command(state):
        return
    handle_start_command(state)  # doesn't return early -- continues processing this run

    if handle_report_command(state):
        pass
    if handle_status_command(state):
        return

    if not state.get("monitoring", True):
        handle_login_blocked_while_stopped(state)
        return

    status = state.get("status", "active")
    if status == "waiting_for_login_command":
        handle_waiting_for_login_command(state)
    elif status == "waiting_for_otp":
        handle_waiting_for_otp(state)
    else:
        handle_active(state)


if __name__ == "__main__":
    main()
