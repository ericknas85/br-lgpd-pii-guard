# BR LGPD PII Guard

[![License: MIT](https://img.shields.io/badge/License-MIT-22d3ee.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-34d399.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-34d399.svg)](#quick-start)
[![Tests](https://img.shields.io/badge/Tests-7%20passing-34d399.svg)](tests/)
[![CI Matrix](https://img.shields.io/badge/CI-Ubuntu_%7C_Windows_%7C_macOS-34d399.svg)](.github/workflows/validate.yml)
[![Glama MCP Score](https://glama.ai/mcp/servers/ericknas85/br-lgpd-pii-guard/badges/score.svg)](https://glama.ai/mcp/servers/ericknas85/br-lgpd-pii-guard)

**[Ler em Portugues (PT-BR)](README.pt-BR.md)**

Local-first **Brazilian LGPD & PII detector, mathematical validator (CPF, CNPJ, Luhn, CNJ judicial process), reversible LLM pseudonymizer, batch log auditor, and zero-dependency MCP Server**.

## Why This Exists

Most open-source PII tools target US SSNs and ignore Brazilian legal/operational data formats, or rely on naive regexes that flood reports with false positives. Meanwhile, banks, clinics, law firms, and D2C operations in Brazil need a **100% local, zero-dependency** layer to protect personal and LGPD Art. 5 sensitive data before sending prompts or logs to LLMs, WhatsApp bots, or CRMs.

- **Zero False Positives (Mathematical Validation):** validates CPF & CNPJ check digits, credit card Luhn checksums, and official CNJ judicial process numbers (`NNNNNNN-DD.AAAA.J.TR.OOOO`).
- **LGPD Art. 5 Classification:** separates `PERSONAL` data (CPF, CNPJ, PIX EVP/UUID, BR phone, email, CNJ) from `SENSITIVE_ART5` health data (CID-10 codes).
- **Reversible LLM Pseudonymization (`tokenize_for_llm` / `detokenize_from_llm`):** replaces PII with deterministic placeholders (`[CPF_1]`, `[EMAIL_1]`) so prompts keep full context while raw personal data never leaves the machine.
- **Zero-Leak Audit Reports:** batch-scans `.json`, `.jsonl`, `.csv`, `.log`, `.txt`, and `.md` files and **always masks values** inside the audit report itself.

## Quick Start (CLI)

```bash
git clone https://github.com/ericknas85/br-lgpd-pii-guard.git
cd br-lgpd-pii-guard

# Audit local logs or folders (exit 1 in CI if any PII is detected)
python skills/br-lgpd-pii-guard/scripts/pii_guard.py ./logs --strict

# Structured JSON output
python skills/br-lgpd-pii-guard/scripts/pii_guard.py ./logs --json
```

## MCP Server (Claude, Antigravity, Cursor, Codex)

All 5 MCP tools are strictly read-only, non-destructive, idempotent, and local-only (`openWorldHint: false`):
- `scan_text_pii`
- `redact_text_pii`
- `tokenize_for_llm`
- `audit_path_pii`
- `validate_br_document`

## Install as an Agent Skill

```bash
npx skills add ericknas85/br-lgpd-pii-guard
```

## Test Suite

```bash
python -m unittest discover -s tests -v
```

## License

MIT License. See [LICENSE](LICENSE).
