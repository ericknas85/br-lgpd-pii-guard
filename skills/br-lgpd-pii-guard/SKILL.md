---
name: br-lgpd-pii-guard
description: "Local-first Brazilian LGPD/PII detector, mathematical validator (CPF, CNPJ, Luhn, CNJ judicial process), reversible LLM pseudonymizer (tokenize/detokenize), batch log auditor, and zero-dependency MCP Server. Use before sending Brazilian personal or sensitive health/legal data (LGPD Art. 5) to LLMs, WhatsApp bots, or CRMs."
---

# BR LGPD PII Guard

Detect, redact, and reversibly pseudonymize Brazilian personal and LGPD Art. 5 sensitive data **100% locally** with zero external Python dependencies.

## Quick Commands

```bash
# Audit local logs, CSVs, or JSON exports (always masks values in the report)
python scripts/pii_guard.py ./logs --strict

# JSON output
python scripts/pii_guard.py ./logs --json
```

## MCP Tools (Read-Only, Local-Only)

- `scan_text_pii`: detects CPF, CNPJ, PIX EVP, BR phone, email, credit card, CNJ judicial process, and CID-10 health codes; classifies `PERSONAL` vs `SENSITIVE_ART5`.
- `redact_text_pii`: redacts text via `[TYPE_REDACTED]` tags or partial masks (`52***25`).
- `tokenize_for_llm`: deterministically pseudonymizes PII (`[CPF_1]`, `[EMAIL_1]`) for safe LLM round-trips and returns a local `token_map`.
- `audit_path_pii`: audits local files/folders and returns a safe masked Markdown/JSON report.
- `validate_br_document`: mathematically validates CPF, CNPJ, Luhn credit card, or CNJ process format.

## Definition of Done

- All CPF/CNPJ/Luhn checks validated mathematically to avoid false positives.
- Audit reports never print raw unmasked PII.
- Reversible tokenization preserves exact round-trip fidelity when restored locally.
