# Threat Intelligence Indicator Analysis Dashboard

A full-stack security tool that checks IP addresses, URLs, and file hashes
against threat intelligence data and classifies them as **safe**,
**suspicious**, or **malicious** — with real-time alerts, a stats dashboard,
and searchable scan history.

## Requirements

- [Node.js](https://nodejs.org) 18 or newer (check with `node -v`)

## 1. Install

Unzip the project, open a terminal in the folder, and run:

```bash
npm install
```

## 2. Run

```bash
npm start
```

Then open **http://localhost:4000** in a browser.

## 3. Log in

Use the built-in demo account:

- **Username:** `demo`
- **Password:** `demo1234`

(Or click "Create an account instead" on the login screen to register your own.)

## 4. Demo it

1. Go to the **History** tab and click **"Seed demo history"**. This runs ~20
   real indicators through the actual analysis engine and backdates the
   results across the last 7 days, so the Dashboard looks like a week of real
   usage instead of being empty.
2. Go to **Dashboard** to show the severity breakdown chart, 7-day scan
   volume, and the recent-alerts feed.
3. Go to **Analyze** and try these live, in front of whoever you're
   demoing to:
   - `185.220.101.45` → malicious (known Tor exit node) — triggers a toast
     alert and a "do not proceed" warning banner.
   - `8.8.8.8` → safe (Google DNS).
   - `http://secure-paypal-verify.com/login` → malicious (phishing domain).
   - `http://totally-legit-offer.xyz/free-gift` → suspicious (bad TLD +
     scam keyword, heuristically scored).
   - `44d88612fea8a8f36de82e1278abb02f` → malicious (EICAR test-file hash).
4. Go to **History** and use the search box / type / severity filters to
   show search-and-filter over scan history.

## How it works

- **Backend:** Node.js + Express (`server.js`). JSON-file storage in `data/`
  (created automatically on first run) — no database setup required.
- **Classification engine:** `lib/analyzer.js`. For each indicator type it:
  1. Validates the format (IPv4 / URL / MD5-SHA1-SHA256 hash).
  2. Checks it against a local curated threat-intel cache
     (`lib/intelSources.js`, modeled on real AbuseIPDB/PhishTank/URLhaus
     entries).
  3. Falls back to rule-based heuristics (private-IP ranges, suspicious TLDs,
     phishing keywords, IP-as-hostname, URL shorteners, etc.) when there's no
     direct match.
  4. Optionally calls **live AbuseIPDB / VirusTotal APIs** instead, if you
     set API keys (see below).
- **Alerting:** malicious/suspicious results trigger a toast notification,
  an inline warning banner with a recommendation, and (if the browser grants
  permission) a native OS notification.
- **Auth:** session-based login (`express-session` + `bcryptjs`), all
  `/api/*` routes except login/register require a session.
- **Frontend:** plain HTML/CSS/JS in `public/` — no build step.

## Optional: live threat-intel APIs

By default the app works fully offline using the local feed + heuristics. To
use real live reputation data instead, get free API keys and set them as
environment variables before running `npm start`:

```bash
export ABUSEIPDB_KEY=your_key_here   # https://www.abuseipdb.com/account/api
export VT_API_KEY=your_key_here      # https://www.virustotal.com/gui/my-apikey
npm start
```

With `ABUSEIPDB_KEY` set, IP lookups query AbuseIPDB live. With `VT_API_KEY`
set, URL and file-hash lookups query VirusTotal live. Without either, the app
falls back to the local engine automatically — nothing breaks.

## Resetting demo data

To wipe scan history and user accounts and start fresh:

```bash
rm -f data/db.json data/users.json
```

(The demo account is recreated automatically on next startup.)
