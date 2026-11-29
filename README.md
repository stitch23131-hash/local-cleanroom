# 🔒 LocalCleanroom v2 — 100% Offline PII Redactor, Pseudonymizer & Batch Scrubber

**Sanitize sensitive customer files, server logs, `.env` configs, and messy CSV/JSON datasets locally before pasting into LLMs or sharing with third-party vendors.**

- **Zero Server Uploads**: The web app runs 100% in browser RAM (`0` network calls — inspectable via browser DevTools `F12 -> Network`).
- **Zero Dependencies CLI**: Includes [`cleanroom_cli.py`](./cleanroom_cli.py) built purely on the Python 3.9+ standard library for recursive directory batch scrubbing and compliance audit JSON generation.
- **Smart Masking Without Breaking Timestamps**:
  - **Consistent Pseudonym Mode** (`[EMAIL_1]`, `[IP_1]`): preserves entity relationships across log lines for effective LLM debugging.
  - **False-Positive Guard**: uses Luhn checksum verification and boundary checks so Unix timestamps (`1732891234567`) and software versions (`v1.2.3.4`) remain untouched.
  - **Covered Patterns**: Emails, Phones, Credit Cards, IPv4 addresses, National IDs (TW ID / US SSN), JWTs, Bearer Tokens, URL query secrets, PEM Private Keys, API Keys (`sk-...`, `ghp_...`, `github_pat_...`, `AKIA...`, `AIza...`, `xoxb-...`), and user-defined custom terms.

## 🌐 Live Zero-Upload Web App
Open **`index.html`** directly on any computer (even with Wi-Fi turned off), or use the hosted static page on GitHub Pages:
👉 **https://stitch23131-hash.github.io/local-cleanroom/**

## 💻 Offline Batch CLI Usage

```bash
# Single file
python cleanroom_cli.py messy_customers.csv -o safe_customers.csv

# Recursive directory batch scrubbing with consistent pseudonyms & audit report
python cleanroom_cli.py ./logs -r -o ./safe_logs --consistent --custom "ProjectOrion,AcmeCorp" --report audit.json
```

## ✅ Tests

```bash
python -m unittest discover -s . -v
node --test test_cleanroom_core.mjs
```

## 📄 License
MIT License — free for personal and commercial compliance workflows.
