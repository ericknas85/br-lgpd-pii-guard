# BR LGPD PII Guard

[![License: MIT](https://img.shields.io/badge/License-MIT-22d3ee.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-34d399.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencias-Zero-34d399.svg)](#inicio-rapido)
[![Tests](https://img.shields.io/badge/Testes-7%20passando-34d399.svg)](tests/)
[![CI Matrix](https://img.shields.io/badge/CI-Ubuntu_%7C_Windows_%7C_macOS-34d399.svg)](.github/workflows/validate.yml)
[![Glama MCP Score](https://glama.ai/mcp/servers/ericknas85/br-lgpd-pii-guard/badges/score.svg)](https://glama.ai/mcp/servers/ericknas85/br-lgpd-pii-guard)

**[Read in English](README.md)**

**Detector local de dados pessoais e LGPD no Brasil, validador matematico (CPF, CNPJ, Luhn, processo CNJ), pseudonimizador reversivel para LLMs, auditor de logs em lote e Servidor MCP com zero dependencias.**

## Por Que Este Projeto Existe

A maioria das ferramentas open-source de PII foca em SSN americano ou usa regex ingenuo cheio de falsos positivos. Enquanto isso, bancos, clinicas, escritorios juridicos e operacoes de WhatsApp/CRM no Brasil precisam de uma camada **100% local e sem dependencias** para proteger dados pessoais e dados sensiveis (Art. 5 da LGPD) antes de enviar prompts ou logs para LLMs.

- **Validacao Matematica Real:** valida digitos verificadores de CPF e CNPJ, algoritmo de Luhn em cartoes e formato oficial de processo judicial CNJ (`NNNNNNN-DD.AAAA.J.TR.OOOO`).
- **Classificacao LGPD (Art. 5):** separa dados pessoais (`PERSONAL`: CPF, CNPJ, chave PIX EVP/UUID, telefone BR, e-mail, CNJ) de dados sensiveis de saude (`SENSITIVE_ART5`: CID-10).
- **Pseudonimizacao Reversivel para LLMs (`tokenize_for_llm` / `detokenize_from_llm`):** troca dados por tokens deterministicos (`[CPF_1]`, `[EMAIL_1]`) mantendo o contexto do prompt e restaurando localmente sem o dado real sair da maquina.
- **Relatorios Sem Vazamento:** audita arquivos `.json`, `.jsonl`, `.csv`, `.log`, `.txt` e `.md` em lote e **sempre mascara os valores** no proprio relatorio.

## Inicio Rapido (CLI)

```bash
git clone https://github.com/ericknas85/br-lgpd-pii-guard.git
cd br-lgpd-pii-guard

# Auditar logs ou pastas locais (exit 1 em CI se encontrar PII/LGPD)
python skills/br-lgpd-pii-guard/scripts/pii_guard.py ./logs --strict

# Saida em JSON estruturado
python skills/br-lgpd-pii-guard/scripts/pii_guard.py ./logs --json
```

## Servidor MCP (Claude, Antigravity, Cursor, Codex)

Todas as 5 tools MCP sao somente leitura, nao destrutivas, idempotentes e 100% locais (`openWorldHint: false`):
- `scan_text_pii`
- `redact_text_pii`
- `tokenize_for_llm`
- `audit_path_pii`
- `validate_br_document`

## Instalar como Agent Skill

```bash
npx skills add ericknas85/br-lgpd-pii-guard
```

## Suite de Testes

```bash
python -m unittest discover -s tests -v
```

## Licenca

Licenca MIT. Veja [LICENSE](LICENSE).
