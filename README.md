# 🔒 LocalCleanroom — 100% Offline CSV / JSON / Log PII Scrubber

**Sanitize sensitive customer files, server logs, and messy spreadsheets locally before pasting into LLMs or sharing with third-party vendors.**

- **Zero Server Uploads**: The web app runs 100% in browser RAM (`0` network calls — inspectable via browser DevTools `F12 -> Network`).
- **Zero Dependencies CLI**: Includes [`cleanroom_cli.py`](./cleanroom_cli.py) built purely on the Python 3.9+ standard library for batch processing thousands of files air-gapped.
- **What It Masks & Cleans**:
  - Emails (`[REDACTED_EMAIL]`)
  - Phone numbers (`[REDACTED_PHONE]`)
  - Credit card / 13–16 digit account numbers (`[REDACTED_CARD]`)
  - Exposed API keys & tokens (`sk-...`, `ghp_...`, `AKIA...`, `AIza...` → `[REDACTED_KEY]`)
  - Exact duplicate row removal & whitespace normalization

## 🌐 Live Zero-Upload Web App
Open **`index.html`** directly on any computer (even with Wi-Fi turned off), or use the hosted static page on GitHub Pages:
👉 **https://stitch23131-hash.github.io/local-cleanroom/**

## 💻 Offline Batch CLI Usage

```bash
python cleanroom_cli.py messy_customers.csv -o safe_customers.csv
```

## 📄 License
MIT License — free for personal and commercial compliance workflows.
