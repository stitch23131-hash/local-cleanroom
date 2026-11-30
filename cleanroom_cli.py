#!/usr/bin/env python3
"""
LocalCleanroom CLI — 100% Offline PII Redactor, Pseudonymizer & Batch Scrubber
Zero external dependencies (Python 3.9+ standard library only). MIT License.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import sys

PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
SECRET_RE = re.compile(
    r"\b("
    r"sk-(?:ant-|proj-|live)?[A-Za-z0-9_-]{16,}"
    r"|(?:sk|rk)_live_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r")\b"
    r"|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"
    r"|https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"
)
CONN_URI_RE = re.compile(
    r"\b((?:https?|ftps?|sftp|smtps?|ldaps?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/@\"']+:)"
    r"(?!\[REDACTED_|\[SECRET_)([^@\s\"']+)(@[^\s\"'`]+)",
    re.IGNORECASE,
)
BEARER_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/-]{16,}=*)")
HTTP_HEADER_SECRET_RE = re.compile(
    r"^([ \t]*(?:X-Api-Key|X-Auth-Token|X-Access-Token|Proxy-Authorization|Cookie|Set-Cookie|Authorization)[ \t]*:[ \t]*)"
    r"(?!Bearer\s+|\[(?:REDACTED_|(?:KEY|SECRET)_\d+\]))([^\s\r\n][^\r\n]{3,})$",
    re.IGNORECASE | re.MULTILINE,
)
URL_SECRET_RE = re.compile(
    r"([?&](?:token|api_key|apikey|secret|password|passwd|access_token|auth)=)([^&\s\"'`]+)",
    re.IGNORECASE,
)
ENV_SECRET_RE = re.compile(
    r"^([ \t]*(?:export[ \t]+)?[A-Za-z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|CLIENT_SECRET|DB_PASS)[A-Za-z0-9_]*[ \t]*=[ \t]*)"
    r"([\"']?)(?!.*\[(?:REDACTED_|(?:KEY|SECRET|JWT|PRIVATE_KEY)_\d+\]))([^\s\"'#\r\n]{4,})(\2)",
    re.MULTILINE,
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?(?![A-Za-z0-9:])"
)
PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:\+\d{1,3}[-.\s]?)?(?:\(\d{2,4}\)[-.\s]?|\d{2,4}[-.\s])\d{3,4}[-.\s]?\d{3,4}\b"
    r"|(?<![A-Za-z0-9_])(?:\+\d{9,14}|0\d{8,10})\b"
)
DATE_LIKE_RE = re.compile(r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}$")
TW_ID_RE = re.compile(r"\b[A-Z][1289]\d{8}\b")
US_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

SUPPORTED_EXTENSIONS = {".csv", ".tsv", ".json", ".txt", ".log", ".md", ".yaml", ".yml", ".xml", ".env"}


def _luhn_valid(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _is_likely_card(raw_val: str) -> bool:
    digits = re.sub(r"\D", "", raw_val)
    if not (13 <= len(digits) <= 19):
        return False
    has_separator = ("-" in raw_val) or (" " in raw_val)
    if has_separator:
        # Grouped numbers like 4532-1122-3344-5566 are treated as explicit card/account patterns.
        return len(re.findall(r"\d+", raw_val)) >= 3
    # Unseparated digits: require card BIN prefix (3-6) and valid Luhn check to avoid Unix ms timestamps.
    if digits[0] not in {"3", "4", "5", "6"}:
        return False
    return _luhn_valid(digits)


def _is_likely_ipv6(raw_val: str) -> bool:
    addr = raw_val.split("/", 1)[0]
    if ":" not in addr:
        return False
    hex_group_re = re.compile(r"^[0-9A-Fa-f]{1,4}$")
    double_colon_parts = addr.split("::")
    if len(double_colon_parts) > 2:
        return False
    if len(double_colon_parts) == 2:
        left = [g for g in double_colon_parts[0].split(":") if g] if double_colon_parts[0] else []
        right = [g for g in double_colon_parts[1].split(":") if g] if double_colon_parts[1] else []
        if not left and not right:
            return False
        if len(left) + len(right) > 7:
            return False
        return all(hex_group_re.match(g) for g in left + right)
    groups = addr.split(":")
    return len(groups) == 8 and all(hex_group_re.match(g) for g in groups)


class _TokenAssigner:
    def __init__(self, consistent: bool) -> None:
        self.consistent = consistent
        self.maps: dict[str, dict[str, str]] = {}
        self.reverse_map: dict[str, str] = {}

    def replace(self, category: str, value: str, fallback: str) -> str:
        if not self.consistent:
            return fallback
        cat_map = self.maps.setdefault(category, {})
        if value not in cat_map:
            tok = f"[{category}_{len(cat_map) + 1}]"
            cat_map[value] = tok
            self.reverse_map[tok] = value
        return cat_map[value]


def restore_text(masked: str, reverse_map: dict[str, str]) -> str:
    """Restore consistent pseudonym tokens back to original values in memory."""
    if not reverse_map:
        return masked
    keys = sorted(reverse_map.keys(), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(k) for k in keys))
    return pattern.sub(lambda m: reverse_map[m.group(0)], masked)


def sanitize_text(
    raw: str,
    *,
    dedup: bool = True,
    trim: bool = True,
    consistent: bool = False,
    mask_email: bool = True,
    mask_phone: bool = True,
    mask_card: bool = True,
    mask_secrets: bool = True,
    mask_ip: bool = True,
    mask_ids: bool = True,
    custom_terms: list[str] | None = None,
    reverse_map: dict[str, str] | None = None,
    _assigner: _TokenAssigner | None = None,
) -> tuple[str, dict[str, int]]:
    stats = {
        "rows": 0,
        "deduped": 0,
        "emails": 0,
        "phones": 0,
        "cards": 0,
        "secrets": 0,
        "ips": 0,
        "ids": 0,
        "custom": 0,
    }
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
    tokens = _assigner if _assigner is not None else _TokenAssigner(consistent=consistent)

    if mask_secrets:
        def _pem_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return tokens.replace("PRIVATE_KEY", match.group(0), "[REDACTED_PRIVATE_KEY]")

        out = PEM_KEY_RE.sub(_pem_sub, out)

        def _jwt_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return tokens.replace("JWT", match.group(0), "[REDACTED_KEY]")

        out = JWT_RE.sub(_jwt_sub, out)

        def _secret_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return tokens.replace("KEY", match.group(0), "[REDACTED_KEY]")

        out = SECRET_RE.sub(_secret_sub, out)

        def _conn_uri_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return match.group(1) + tokens.replace("SECRET", match.group(2), "[REDACTED_SECRET]") + match.group(3)

        out = CONN_URI_RE.sub(_conn_uri_sub, out)

        def _bearer_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return match.group(1) + tokens.replace("KEY", match.group(2), "[REDACTED_KEY]")

        out = BEARER_RE.sub(_bearer_sub, out)

        def _http_header_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return match.group(1) + tokens.replace("SECRET", match.group(2).strip(), "[REDACTED_SECRET]")

        out = HTTP_HEADER_SECRET_RE.sub(_http_header_sub, out)

        def _url_secret_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return match.group(1) + tokens.replace("SECRET", match.group(2), "[REDACTED_SECRET]")

        out = URL_SECRET_RE.sub(_url_secret_sub, out)

        def _env_secret_sub(match: re.Match[str]) -> str:
            stats["secrets"] += 1
            return (
                match.group(1)
                + match.group(2)
                + tokens.replace("SECRET", match.group(3), "[REDACTED_SECRET]")
                + match.group(4)
            )

        out = ENV_SECRET_RE.sub(_env_secret_sub, out)

    if mask_email:
        def _email_sub(match: re.Match[str]) -> str:
            stats["emails"] += 1
            return tokens.replace("EMAIL", match.group(0), "[REDACTED_EMAIL]")

        out = EMAIL_RE.sub(_email_sub, out)

    if mask_card:
        def _card_sub(match: re.Match[str]) -> str:
            val = match.group(0)
            if not _is_likely_card(val):
                return val
            stats["cards"] += 1
            return tokens.replace("CARD", val, "[REDACTED_CARD]")

        out = CARD_RE.sub(_card_sub, out)

    if mask_ids:
        def _id_sub(match: re.Match[str]) -> str:
            stats["ids"] += 1
            return tokens.replace("ID", match.group(0), "[REDACTED_ID]")

        out = US_SSN_RE.sub(_id_sub, out)
        out = TW_ID_RE.sub(_id_sub, out)

    if mask_ip:
        def _ip_sub(match: re.Match[str]) -> str:
            stats["ips"] += 1
            return tokens.replace("IP", match.group(0), "[REDACTED_IP]")

        out = IPV4_RE.sub(_ip_sub, out)

        def _ipv6_sub(match: re.Match[str]) -> str:
            val = match.group(0)
            if not _is_likely_ipv6(val):
                return val
            stats["ips"] += 1
            return tokens.replace("IP", val, "[REDACTED_IP]")

        out = IPV6_CANDIDATE_RE.sub(_ipv6_sub, out)

    if mask_phone:
        def _phone_sub(match: re.Match[str]) -> str:
            val = match.group(0)
            if DATE_LIKE_RE.match(val):
                return val
            digits = re.sub(r"\D", "", val)
            if len(digits) < 8 or len(digits) > 15:
                return val
            stats["phones"] += 1
            return tokens.replace("PHONE", val, "[REDACTED_PHONE]")

        out = PHONE_RE.sub(_phone_sub, out)

    if custom_terms:
        cleaned_terms = [t.strip() for t in custom_terms if t and t.strip()]
        if cleaned_terms:
            cleaned_terms.sort(key=len, reverse=True)
            custom_re = re.compile("|".join(re.escape(t) for t in cleaned_terms), re.IGNORECASE)

            def _custom_sub(match: re.Match[str]) -> str:
                stats["custom"] += 1
                return tokens.replace("CUSTOM", match.group(0).lower(), "[REDACTED_CUSTOM]")

            out = custom_re.sub(_custom_sub, out)

    if reverse_map is not None:
        reverse_map.update(tokens.reverse_map)

    return out + ("\n" if out else ""), stats


def _collect_input_files(target: pathlib.Path, recursive: bool) -> list[pathlib.Path]:
    if target.is_file():
        return [target]
    pattern = "**/*" if recursive else "*"
    files = [
        p for p in target.glob(pattern)
        if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS and ".sanitized." not in p.name
    ]
    return sorted(files)


PROFILE_FLAGS = {
    "all": {"mask_email": True, "mask_phone": True, "mask_card": True, "mask_secrets": True, "mask_ip": True, "mask_ids": True},
    "devops": {"mask_email": False, "mask_phone": False, "mask_card": False, "mask_secrets": True, "mask_ip": True, "mask_ids": False},
    "pii": {"mask_email": True, "mask_phone": True, "mask_card": True, "mask_secrets": False, "mask_ip": True, "mask_ids": True},
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="100% offline CSV/JSON/Log PII scrubber, pseudonymizer, and deduplicator."
    )
    parser.add_argument("input", type=pathlib.Path, help="Input file or directory path")
    parser.add_argument("-o", "--output", type=pathlib.Path, help="Output file or directory path")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recursively process directory")
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILE_FLAGS.keys()),
        default="all",
        help="Masking preset profile: all (default), devops (secrets/IPs), or pii (emails/phones/cards/IDs/IPs)",
    )
    parser.add_argument("--consistent", action="store_true", help="Use consistent tokens ([EMAIL_1], [IP_1])")
    parser.add_argument("--save-map", type=pathlib.Path, help="Save local consistent token map JSON (for --restore)")
    parser.add_argument("--restore", action="store_true", help="Restore consistent tokens in input file using --map")
    parser.add_argument("--map", type=pathlib.Path, help="Path to local token map JSON used with --restore")
    parser.add_argument("--no-dedup", action="store_true", help="Keep duplicate rows")
    parser.add_argument("--no-trim", action="store_true", help="Keep blank lines and surrounding whitespace")
    parser.add_argument("--no-ip", action="store_true", help="Do not mask IPv4/IPv6 addresses")
    parser.add_argument("--no-ids", action="store_true", help="Do not mask national IDs / SSNs")
    parser.add_argument("--no-secrets", action="store_true", help="Do not mask API keys, HTTP headers, DB URIs, or .env secrets")
    parser.add_argument("--custom", type=str, default="", help="Comma-separated custom sensitive terms to mask")
    parser.add_argument("--dry-run", action="store_true", help="Scan and report without writing files")
    parser.add_argument("--report", type=pathlib.Path, help="Write JSON compliance audit report to path")
    args = parser.parse_args(argv)

    if not args.input.exists():
        print(f"Error: input path not found: {args.input}", file=sys.stderr)
        return 1

    if args.restore:
        if not args.map or not args.map.exists():
            print("Error: --restore requires an existing --map JSON file.", file=sys.stderr)
            return 1
        if not args.input.is_file():
            print("Error: --restore expects a single input file.", file=sys.stderr)
            return 1
        reverse_map = json.loads(args.map.read_text(encoding="utf-8"))
        masked_raw = args.input.read_text(encoding="utf-8", errors="replace")
        restored = restore_text(masked_raw, reverse_map)
        out_path = args.output or args.input.with_name(f"{args.input.stem}.restored{args.input.suffix}")
        if not args.dry_run:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(restored, encoding="utf-8")
        print(f"{'Restored (dry-run)' if args.dry_run else f'Restored -> {out_path}'} | Tokens available: {len(reverse_map)}")
        return 0

    files = _collect_input_files(args.input, recursive=args.recursive)
    if not files:
        print(f"No supported files found in: {args.input}", file=sys.stderr)
        return 1

    profile = dict(PROFILE_FLAGS[args.profile])
    if args.no_ip:
        profile["mask_ip"] = False
    if args.no_ids:
        profile["mask_ids"] = False
    if args.no_secrets:
        profile["mask_secrets"] = False

    custom_terms = [t.strip() for t in args.custom.split(",") if t.strip()] if args.custom else []
    audit_entries: list[dict[str, object]] = []
    totals = {
        "files": 0,
        "rows": 0,
        "deduped": 0,
        "emails": 0,
        "phones": 0,
        "cards": 0,
        "secrets": 0,
        "ips": 0,
        "ids": 0,
        "custom": 0,
    }

    shared_assigner = _TokenAssigner(consistent=args.consistent)
    is_batch = args.input.is_dir()
    for src in files:
        raw = src.read_text(encoding="utf-8", errors="replace")
        cleaned, stats = sanitize_text(
            raw,
            dedup=not args.no_dedup,
            trim=not args.no_trim,
            consistent=args.consistent,
            mask_email=profile["mask_email"],
            mask_phone=profile["mask_phone"],
            mask_card=profile["mask_card"],
            mask_secrets=profile["mask_secrets"],
            mask_ip=profile["mask_ip"],
            mask_ids=profile["mask_ids"],
            custom_terms=custom_terms,
            _assigner=shared_assigner,
        )

        if is_batch:
            rel = src.relative_to(args.input)
            out_base = args.output or (args.input / "sanitized_output")
            out_path = out_base / rel
        else:
            out_path = args.output or src.with_name(f"{src.stem}.sanitized{src.suffix}")

        if not args.dry_run:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(cleaned, encoding="utf-8")

        totals["files"] += 1
        for k, v in stats.items():
            totals[k] += v

        audit_entries.append({"file": str(src), "output": str(out_path), "stats": stats})
        action = "Scanned (dry-run)" if args.dry_run else f"Saved -> {out_path}"
        print(
            f"{action} | Rows: {stats['rows']} (Deduped: {stats['deduped']}) | "
            f"Masked: {stats['emails']} emails, {stats['phones']} phones, "
            f"{stats['cards']} cards, {stats['ips']} IPs, {stats['ids']} IDs, "
            f"{stats['secrets']} keys, {stats['custom']} custom"
        )

    if args.save_map:
        if not args.consistent:
            print("Warning: --save-map skipped because --consistent was not enabled.", file=sys.stderr)
        elif not args.dry_run:
            args.save_map.parent.mkdir(parents=True, exist_ok=True)
            args.save_map.write_text(json.dumps(shared_assigner.reverse_map, indent=2), encoding="utf-8")
            print(f"Local token map saved -> {args.save_map} (keep offline; do not upload)")

    if args.report:
        report_payload = {
            "tool": "LocalCleanroom v2.2",
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "profile": args.profile,
            "mode": "consistent_pseudonym" if args.consistent else "redacted",
            "dry_run": args.dry_run,
            "totals": totals,
            "files": audit_entries,
        }
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        print(f"Audit report saved -> {args.report}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
