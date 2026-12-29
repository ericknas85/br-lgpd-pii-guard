#!/usr/bin/env python3
"""
BR LGPD PII Guard - Local-First Brazilian PII & LGPD Detector, Redactor, and LLM Tokenizer.

Features:
- Mathematical validators (CPF, CNPJ check digits, Credit Card Luhn, CNJ judicial process)
- LGPD Art. 5 classification: PERSONAL vs SENSITIVE_ART5 (CID-10 health codes)
- Brazilian patterns: CPF, CNPJ, PIX EVP (UUID), BR mobile/landline phone, email,
  credit card, CNJ judicial process number, Mercosul license plate, CEP
- Safe redaction (mask or tag) AND reversible deterministic LLM tokenization
  (`tokenize_for_llm` / `detokenize_from_llm`)
- Local batch folder/file scanner (.json, .jsonl, .csv, .log, .txt, .md) with
  reports that NEVER leak raw PII values.

Zero external dependencies (Python 3.8+ standard library only). Fail-open always.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
SCANNABLE_EXTS = {".json", ".jsonl", ".csv", ".tsv", ".log", ".txt", ".md", ".yaml", ".yml"}

# Compiled patterns
RE_CPF = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
RE_CNPJ = re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b")
RE_CNJ = re.compile(r"\b\d{7}-\d{2}\.\d{4}\.\d\.\d{2}\.\d{4}\b")
RE_PIX_EVP = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_PHONE_BR = re.compile(r"(?:\+?55\s?)?(?:\(?\d{2}\)?\s?)(?:9\d{4}|\d{4})-?\d{4}\b")
RE_CARD = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
RE_CID10 = re.compile(r"\bCID(?:-?10)?\s*[:\-]?\s*([A-TV-Z]\d{2}(?:\.\d{1,2})?)\b", re.IGNORECASE)
RE_MERCOSUL = re.compile(r"\b[A-Z]{3}[0-9][A-Z][0-9]{2}\b")


def _digits_only(value: str) -> str:
    return re.sub(r"\D", "", value or "")


def is_valid_cpf(value: str) -> bool:
    """Validate Brazilian CPF using official check-digit algorithm."""
    digits = _digits_only(value)
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    nums = [int(c) for c in digits]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    d1 = (s1 * 10) % 11
    d1 = 0 if d1 == 10 else d1
    if d1 != nums[9]:
        return False
    s2 = sum(nums[i] * (11 - i) for i in range(10))
    d2 = (s2 * 10) % 11
    d2 = 0 if d2 == 10 else d2
    return d2 == nums[10]


def is_valid_cnpj(value: str) -> bool:
    """Validate Brazilian CNPJ using official check-digit algorithm."""
    digits = _digits_only(value)
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    nums = [int(c) for c in digits]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r1 = sum(nums[i] * w1[i] for i in range(12)) % 11
    d1 = 0 if r1 < 2 else 11 - r1
    if d1 != nums[12]:
        return False
    w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r2 = sum(nums[i] * w2[i] for i in range(13)) % 11
    d2 = 0 if r2 < 2 else 11 - r2
    return d2 == nums[13]


def is_valid_luhn(value: str) -> bool:
    """Validate credit card number using Luhn algorithm."""
    digits = _digits_only(value)
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_cnj(value: str) -> bool:
    """Validate Brazilian CNJ judicial process number format."""
    return bool(RE_CNJ.fullmatch((value or "").strip()))


def mask_value(pii_type: str, raw: str) -> str:
    """Mask raw PII safely so reports never leak unmasked personal data."""
    if not raw:
        return "***"
    if pii_type == "EMAIL" and "@" in raw:
        user, dom = raw.split("@", 1)
        return f"{user[:2]}***@{dom}"
    if len(raw) <= 6:
        return "***"
    return f"{raw[:2]}{'*' * max(3, len(raw) - 4)}{raw[-2:]}"


def _collect_matches(text: str) -> List[Dict[str, Any]]:
    """Find non-overlapping validated PII/LGPD spans in text."""
    candidates: List[Dict[str, Any]] = []

    def add(start: int, end: int, ptype: str, category: str, severity: str, raw: str) -> None:
        candidates.append(
            {
                "start": start,
                "end": end,
                "type": ptype,
                "lgpd_category": category,
                "severity": severity,
                "raw": raw,
                "masked_value": mask_value(ptype, raw),
            }
        )

    for m in RE_CNJ.finditer(text):
        add(m.start(), m.end(), "CNJ_PROCESS", "PERSONAL", "MEDIUM", m.group(0))

    for m in RE_PIX_EVP.finditer(text):
        add(m.start(), m.end(), "PIX_EVP", "PERSONAL", "HIGH", m.group(0))

    for m in RE_CID10.finditer(text):
        add(m.start(), m.end(), "CID10_HEALTH", "SENSITIVE_ART5", "CRITICAL", m.group(0))

    for m in RE_EMAIL.finditer(text):
        add(m.start(), m.end(), "EMAIL", "PERSONAL", "MEDIUM", m.group(0))

    for m in RE_CNPJ.finditer(text):
        if is_valid_cnpj(m.group(0)):
            add(m.start(), m.end(), "CNPJ", "PERSONAL", "MEDIUM", m.group(0))

    for m in RE_CPF.finditer(text):
        if is_valid_cpf(m.group(0)):
            add(m.start(), m.end(), "CPF", "PERSONAL", "HIGH", m.group(0))

    for m in RE_CARD.finditer(text):
        raw = m.group(0).strip()
        if len(_digits_only(raw)) >= 13 and is_valid_luhn(raw):
            add(m.start(), m.end(), "CREDIT_CARD", "PERSONAL", "CRITICAL", raw)

    for m in RE_PHONE_BR.finditer(text):
        raw = m.group(0).strip()
        if len(_digits_only(raw)) in (10, 11, 12, 13):
            add(m.start(), m.end(), "PHONE_BR", "PERSONAL", "MEDIUM", raw)

    # Deduplicate overlapping spans (prefer longer / higher-priority matches)
    candidates.sort(key=lambda x: (x["start"], -(x["end"] - x["start"])))
    resolved: List[Dict[str, Any]] = []
    last_end = -1
    for c in candidates:
        if c["start"] >= last_end:
            resolved.append(c)
            last_end = c["end"]
    return resolved


def scan_pii(text: str) -> Dict[str, Any]:
    """Scan text for Brazilian PII & LGPD sensitive data (Seam 2). Never returns raw PII."""
    matches = _collect_matches(text or "")
    public_findings = [
        {
            "type": m["type"],
            "lgpd_category": m["lgpd_category"],
            "severity": m["severity"],
            "start": m["start"],
            "end": m["end"],
            "masked_value": m["masked_value"],
        }
        for m in matches
    ]

    severities = {f["severity"] for f in public_findings}
    if "CRITICAL" in severities or any(f["lgpd_category"] == "SENSITIVE_ART5" for f in public_findings):
        risk = "HIGH"
    elif "HIGH" in severities:
        risk = "HIGH"
    elif "MEDIUM" in severities:
        risk = "MEDIUM"
    else:
        risk = "NONE"

    counts: Dict[str, int] = {}
    for f in public_findings:
        counts[f["type"]] = counts.get(f["type"], 0) + 1

    return {
        "finding_count": len(public_findings),
        "risk_level": risk,
        "has_sensitive_art5": any(f["lgpd_category"] == "SENSITIVE_ART5" for f in public_findings),
        "counts_by_type": counts,
        "findings": public_findings,
    }


def redact_pii(text: str, mode: str = "tag") -> Dict[str, Any]:
    """Redact PII from text using `tag` ([CPF_REDACTED]) or `mask` (52***25) mode (Seam 3)."""
    matches = _collect_matches(text or "")
    out_parts: List[str] = []
    cursor = 0
    for m in matches:
        out_parts.append(text[cursor : m["start"]])
        replacement = f"[{m['type']}_REDACTED]" if mode == "tag" else m["masked_value"]
        out_parts.append(replacement)
        cursor = m["end"]
    out_parts.append((text or "")[cursor:])
    return {
        "mode": mode,
        "redacted_count": len(matches),
        "redacted_text": "".join(out_parts),
    }


def tokenize_for_llm(text: str) -> Dict[str, Any]:
    """
    Replace PII with deterministic reversible placeholders ([CPF_1], [EMAIL_1])
    so prompts can be sent safely to LLMs and restored locally (Seam 3).
    """
    matches = _collect_matches(text or "")
    value_to_token: Dict[Tuple[str, str], str] = {}
    token_map: Dict[str, str] = {}
    type_counters: Dict[str, int] = {}

    out_parts: List[str] = []
    cursor = 0
    for m in matches:
        out_parts.append(text[cursor : m["start"]])
        key = (m["type"], m["raw"])
        if key not in value_to_token:
            idx = type_counters.get(m["type"], 0) + 1
            type_counters[m["type"]] = idx
            placeholder = f"[{m['type']}_{idx}]"
            value_to_token[key] = placeholder
            token_map[placeholder] = m["raw"]
        out_parts.append(value_to_token[key])
        cursor = m["end"]
    out_parts.append((text or "")[cursor:])

    return {
        "tokenized_count": len(matches),
        "unique_entities": len(token_map),
        "tokenized_text": "".join(out_parts),
        "token_map": token_map,
    }


def detokenize_from_llm(tokenized_text: str, token_map: Dict[str, str]) -> str:
    """Restore original PII locally from LLM output using the local token_map."""
    result = tokenized_text or ""
    for placeholder, original in (token_map or {}).items():
        result = result.replace(placeholder, original)
    return result


def audit_paths(paths: Sequence[str], max_files: int = 500) -> Dict[str, Any]:
    """Audit local files or folders for LGPD/PII leaks (Seam 4). Fail-open."""
    file_reports: List[Dict[str, Any]] = []
    files_scanned = 0
    total_findings = 0

    for raw in paths:
        target = Path(raw).expanduser()
        if not target.exists():
            continue
        candidates: List[Path] = []
        if target.is_file():
            candidates.append(target)
        else:
            for root, dirs, files in os.walk(target):
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
                for fname in files:
                    fpath = Path(root) / fname
                    if fpath.suffix.lower() in SCANNABLE_EXTS:
                        candidates.append(fpath)
                    if len(candidates) >= max_files:
                        break
                if len(candidates) >= max_files:
                    break

        for fpath in candidates:
            try:
                content = fpath.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            files_scanned += 1
            res = scan_pii(content)
            if res["finding_count"] > 0:
                total_findings += res["finding_count"]
                file_reports.append(
                    {
                        "path": str(fpath),
                        "risk_level": res["risk_level"],
                        "finding_count": res["finding_count"],
                        "counts_by_type": res["counts_by_type"],
                        "findings": res["findings"],
                    }
                )

    return {
        "files_scanned": files_scanned,
        "files_with_pii": len(file_reports),
        "total_findings": total_findings,
        "files": file_reports,
    }


def render_markdown_report(report: Dict[str, Any]) -> str:
    """Render a safe Markdown LGPD audit report (never prints unmasked PII)."""
    lines = [
        "# BR LGPD PII Audit Report",
        "",
        f"- **Files scanned:** {report['files_scanned']}",
        f"- **Files with PII/LGPD findings:** {report['files_with_pii']}",
        f"- **Total findings:** {report['total_findings']}",
        "",
    ]
    if not report["files"]:
        lines.append("No Brazilian PII or LGPD sensitive data detected.")
    else:
        lines.append("## Flagged Files (Values Masked)")
        lines.append("")
        for f in report["files"]:
            summary = ", ".join(f"{k}: {v}" for k, v in sorted(f["counts_by_type"].items()))
            lines.append(f"- `{f['path']}` **[{f['risk_level']}]** ({f['finding_count']} findings: {summary})")
            for item in f["findings"][:5]:
                lines.append(f"  - `{item['type']}` ({item['lgpd_category']}): `{item['masked_value']}`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Local-first Brazilian LGPD/PII scanner and LLM tokenizer.")
    parser.add_argument("paths", nargs="+", help="File(s) or directory(ies) to audit.")
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if any PII/LGPD finding is detected.")
    args = parser.parse_args()

    report = audit_paths(args.paths)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_markdown_report(report))

    if args.strict and report["total_findings"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
