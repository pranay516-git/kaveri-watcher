# Kaveri on Wheels tanker watcher

Checks the Kaveri on Wheels tanker-availability API every 5 minutes, for
free, using GitHub Actions (your laptop does not need to be on). The moment
a tanker capacity becomes available, you get a Telegram message.

## Important limitation: your login expires every ~4 hours

The website gives you a login token that expires 4 hours after you log in.
This script cannot refresh that token itself (it would need an OTP sent to
your phone). So:

- Every ~4 hours, you need to redo the "copy as cURL" step below and update
  two GitHub secrets (`AUTH_TOKEN` and `COOKIE`).
- If you forget, the checker will notice the login failing and send you a
  Telegram message telling you to refresh it — it won't fail silently.

## One-time setup

### 1. Create a private GitHub repository

- Go to github.com (make a free account if you don't have one).
- Create a **new, private** repository, e.g. `kaveri-watcher`.
- Upload these three files into it, keeping the folder structure:
  - `checker.py`
  - `.github/workflows/check-tanker.yml`
  - `README.md` (optional, just for your own reference)

You can do this via the GitHub web UI ("Add file" → "Upload files" — but
note you'll need to create the `.github/workflows/` folder path by typing
it into the filename box when uploading `check-tanker.yml`).

### 2. Create a Telegram bot (2 minutes, free)

1. Open Telegram, search for **@BotFather**, and start a chat with it.
2. Send `/newbot`, give it a name and a username when asked.
3. BotFather will reply with a **bot token** that looks like
   `123456789:AAExampleTokenHere`. Save this.
4. Send your new bot any message (e.g. "hi") so it knows about you.
5. In your browser, visit:
   `https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates`
   (replace `<YOUR_BOT_TOKEN>` with the token from step 3).
6. In the JSON reply, find `"chat":{"id":123456789,...}` — that number is
   your **chat ID**. Save this too.

### 3. Add secrets to your GitHub repo

In your repo: **Settings → Secrets and variables → Actions → New repository
secret**. Add each of these one at a time:

| Secret name | Value |
|---|---|
| `PHONE_NUMBER` | Your phone number as used on the site, e.g. `8333847444` |
| `AUTH_TOKEN` | The value after `Bearer ` in the Authorization header (see step 4 below) |
| `COOKIE` | The full cookie string (see step 4 below) |
| `TELEGRAM_BOT_TOKEN` | From BotFather |
| `TELEGRAM_CHAT_ID` | From the getUpdates step |

### 4. Getting `AUTH_TOKEN` and `COOKIE` (do this now, and every ~4 hours)

1. Log into https://kaverionwheels.bwssb.gov.in and go to "Book Tanker".
2. Open DevTools (F12) → **Network** tab → filter by "fetch/xhr".
3. Refresh the page.
4. Find the request to `available-capacities`, right-click it →
   **Copy → Copy as cURL**.
5. In that copied text:
   - The value after `Authorization: Bearer ` (a long string starting with
     `eyJ...`) → this is your `AUTH_TOKEN` secret.
   - The value after `-b "..."` (the cookie string) → this is your `COOKIE`
     secret.
6. Update those two secrets in GitHub (Settings → Secrets → click the
   secret name → Update).

Treat `AUTH_TOKEN` and `COOKIE` like a password — anyone with them can act
as you're logged in until they expire. Only ever put them into GitHub's
encrypted secrets, never into the code files or anywhere public.

### 5. Turn it on

- Go to the **Actions** tab in your repo. If prompted, click "I understand
  my workflows, enable them."
- It will now run automatically every 5 minutes.
- You can also click **Run workflow** manually any time to test it
  immediately (use this right after setup to confirm it works).

## What you'll receive

- **Nothing** while tankers are unavailable (no spam).
- **A Telegram alert** the moment tanker capacities appear.
- **A different Telegram alert** if your token has expired, telling you to
  refresh it.
