#!/usr/bin/env python3
"""
LocalCleanroom CLI — 100% Offline PII Redactor & CSV/Log Deduplicator
Zero external dependencies (Python 3.9+ standard library only). MIT License.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

SECRET_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16})\b"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
PHONE_RE = re.compile(r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)\d{3,4}[-.\s]?\d{3,4}\b")


def sanitize_text(
    raw: str,
    *,
    dedup: bool = True,
    trim: bool = True,
    mask_email: bool = True,
    mask_phone: bool = True,
    mask_card: bool = True,
    mask_secrets: bool = True,
) -> tuple[str, dict[str, int]]:
    stats = {"rows": 0, "deduped": 0, "emails": 0, "phones": 0, "cards": 0, "secrets": 0}
    lines = raw.replace("\r\n", "\n").split("\n")

    if trim:
        lines = [ln.strip() for ln in lines if ln.strip()]

    if dedup:
        seen: set[str] = set()
        unique: list[str] = []
        for ln in lines:
            if ln in seen:
                stats["deduped"] += 1
            else:
                seen.add(ln)
                unique.append(ln)
        lines = unique

    stats["rows"] = len(lines)
    out = "\n".join(lines)

    if mask_secrets:
        out, n = SECRET_RE.subn("[REDACTED_KEY]", out)
        stats["secrets"] = n
    if mask_email:
        out, n = EMAIL_RE.subn("[REDACTED_EMAIL]", out)
        stats["emails"] = n
    if mask_card:
        out, n = CARD_RE.subn("[REDACTED_CARD]", out)
        stats["cards"] = n
    if mask_phone:
        def _phone_sub(match: re.Match[str]) -> str:
            val = match.group(0)
            if len(re.sub(r"\D", "", val)) < 8:
                return val
            stats["phones"] += 1
            return "[REDACTED_PHONE]"

        out = PHONE_RE.sub(_phone_sub, out)

    return out + ("\n" if out else ""), stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="100% offline CSV/JSON/Log PII scrubber and deduplicator."
    )
    parser.add_argument("input", type=pathlib.Path, help="Input file path (.csv, .json, .log, .txt)")
    parser.add_argument("-o", "--output", type=pathlib.Path, help="Output file path")
    parser.add_argument("--no-dedup", action="store_true", help="Keep duplicate rows")
    args = parser.parse_args(argv)

    if not args.input.exists():
        print(f"Error: input file not found: {args.input}", file=sys.stderr)
        return 1

    raw = args.input.read_text(encoding="utf-8", errors="replace")
    cleaned, stats = sanitize_text(raw, dedup=not args.no_dedup)

    out_path = args.output or args.input.with_name(f"{args.input.stem}.sanitized{args.input.suffix}")
    out_path.write_text(cleaned, encoding="utf-8")
    print(
        f"Saved -> {out_path} | Rows: {stats['rows']} (Deduped: {stats['deduped']}) | "
        f"Masked: {stats['emails']} emails, {stats['phones']} phones, "
        f"{stats['cards']} cards, {stats['secrets']} keys"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
