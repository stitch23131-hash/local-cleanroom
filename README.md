# 🔒 LocalCleanroom v2.1 — 100% Offline PII Redactor, Pseudonymizer & AI Reply Restorer

**Sanitize sensitive customer files, server logs, `.env` configs, database URIs, and messy CSV/JSON datasets locally before pasting into LLMs or sharing with third-party vendors.**

- **Zero Server Uploads**: The web app runs 100% in browser RAM (`0` network calls — inspectable via browser DevTools `F12 -> Network`).
- **Zero Dependencies CLI**: Includes [`cleanroom_cli.py`](./cleanroom_cli.py) built purely on the Python 3.9+ standard library for recursive directory batch scrubbing and compliance audit JSON generation.
- **Smart Masking & Local Round-Trip Restore**:
  - **Consistent Pseudonym Mode** (`[EMAIL_1]`, `[IP_1]`, `[SECRET_1]`): preserves entity relationships across log lines for effective LLM debugging, and includes an **in-RAM AI Reply Restorer** (`restoreText` / `restore_text`) to re-hydrate LLM responses locally.
  - **False-Positive Guard**: uses Luhn checksum verification and boundary checks so Unix timestamps (`1732891234567`) and software versions (`v1.2.3.4`) remain untouched.
  - **Covered Patterns**: Emails, Phones, Credit Cards, IPv4 addresses, National IDs (TW ID / US SSN), DB Connection URIs (`postgres://`, `mongodb+srv://`, `redis://`), `.env` secrets (`DB_PASSWORD`, `API_KEY`, etc.), JWTs, Bearer Tokens, URL query secrets, PEM Private Keys, SaaS API Keys (`sk-...`, `sk_live_...`, `whsec_...`, `ghp_...`, `github_pat_...`, `hf_...`, `npm_...`, `AKIA...`, `AIza...`, `xoxb-...`, Slack webhooks), and user-defined custom terms.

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
