"""
Kaveri on Wheels tanker-availability watcher.

Checks the BWSSB "Kaveri on Wheels" available-capacities API. If any tanker
capacities are available, sends a Telegram alert. If the login token/cookie
has expired, sends a different alert telling you to refresh your credentials.

All secrets are read from environment variables, which in GitHub Actions
come from encrypted repository secrets (never hard-coded here).
"""

import os
import sys

import requests

API_URL = "https://kaverionwheels.bwssb.gov.in/api/tanker/available-capacities"

PHONE_NUMBER = os.environ["PHONE_NUMBER"]
AUTH_TOKEN = os.environ["AUTH_TOKEN"]
COOKIE = os.environ["COOKIE"]
TELEGRAM_BOT_TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
TELEGRAM_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]


def send_telegram(message: str) -> None:
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        requests.post(url, data={"chat_id": TELEGRAM_CHAT_ID, "text": message}, timeout=15)
    except requests.RequestException as e:
        # Don't crash the whole job just because the alert failed to send.
        print(f"Failed to send Telegram message: {e}")


def main() -> None:
    headers = {
        "Accept": "application/json, text/plain, */*",
        "Authorization": f"Bearer {AUTH_TOKEN}",
        "Cookie": COOKIE,
        "Referer": "https://kaverionwheels.bwssb.gov.in/",
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"
        ),
    }
    params = {"phoneNumber": PHONE_NUMBER}

    try:
        resp = requests.get(API_URL, headers=headers, params=params, timeout=20)
    except requests.RequestException as e:
        print(f"Request failed (network error): {e}")
        return

    if resp.status_code in (401, 403):
        send_telegram(
            "\u26a0\ufe0f Kaveri on Wheels checker: your login has expired "
            "(401/403 from the API). Please log in on the website again, "
            "grab a fresh AUTH_TOKEN + COOKIE, and update the GitHub secrets."
        )
        return

    if resp.status_code != 200:
        print(f"Unexpected status {resp.status_code}: {resp.text[:500]}")
        return

    try:
        body = resp.json()
    except ValueError:
        print(f"Response wasn't JSON: {resp.text[:500]}")
        return

    data = body.get("data") or []

    if data:
        send_telegram(
            "\U0001f6b0 Tanker slots are OPEN on Kaveri on Wheels right now! "
            f"Go book: https://kaverionwheels.bwssb.gov.in/#/create-order\n\n"
            f"Details: {data}"
        )
        print("ALERT SENT: slots available.")
    else:
        print("No slots available right now. Nothing to do.")


if __name__ == "__main__":
    main()
