#!/usr/bin/env python3
"""
BR LGPD PII Guard - Zero-Dependency MCP Server (JSON-RPC 2.0 over stdio).

All 5 tools are strictly read-only, non-destructive, idempotent, and local-only
(openWorldHint=False). No personal data ever leaves the user's machine.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "br-lgpd-pii-guard" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import pii_guard  # noqa: E402

SERVER_INFO = {"name": "br-lgpd-pii-guard", "version": "1.0.0"}

_READONLY_LOCAL_HINTS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "scan_text_pii",
        "description": "Scan text for Brazilian PII and LGPD Art. 5 sensitive data (CPF, CNPJ, PIX EVP, BR phone, email, credit card, CNJ judicial process, CID-10). Returns masked snippets only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Input text to scan locally for Brazilian PII/LGPD data."}
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": dict(_READONLY_LOCAL_HINTS),
    },
    {
        "name": "redact_text_pii",
        "description": "Redact Brazilian PII and LGPD sensitive data from text using tag mode ([CPF_REDACTED]) or partial mask mode (52***25).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Input text to redact."},
                "mode": {"type": "string", "enum": ["tag", "mask"], "default": "tag", "description": "Redaction format."},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": dict(_READONLY_LOCAL_HINTS),
    },
    {
        "name": "tokenize_for_llm",
        "description": "Pseudonymize Brazilian PII deterministically ([CPF_1], [EMAIL_1], [CNJ_1]) for safe LLM round-trips and return a local token_map for restoration.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Prompt or document text to pseudonymize before sending to an LLM."}
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": dict(_READONLY_LOCAL_HINTS),
    },
    {
        "name": "audit_path_pii",
        "description": "Audit local files or directories (.json, .jsonl, .csv, .log, .txt, .md) for Brazilian PII/LGPD leaks and return a masked report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "description": "Local file or directory paths to scan."}
            },
            "required": ["paths"],
            "additionalProperties": False,
        },
        "annotations": dict(_READONLY_LOCAL_HINTS),
    },
    {
        "name": "validate_br_document",
        "description": "Mathematically validate Brazilian documents (CPF, CNPJ check digits, Credit Card Luhn, or CNJ judicial process format).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_type": {"type": "string", "enum": ["cpf", "cnpj", "luhn", "cnj"], "description": "Document type to validate."},
                "value": {"type": "string", "description": "Document value to validate."},
            },
            "required": ["document_type", "value"],
            "additionalProperties": False,
        },
        "annotations": dict(_READONLY_LOCAL_HINTS),
    },
]


def handle_tool_call(name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    args = arguments or {}
    try:
        if name == "scan_text_pii":
            res = pii_guard.scan_pii(str(args.get("text", "")))
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}], "structuredContent": res, "isError": False}
        if name == "redact_text_pii":
            res = pii_guard.redact_pii(str(args.get("text", "")), mode=str(args.get("mode", "tag")))
            return {"content": [{"type": "text", "text": res["redacted_text"]}], "structuredContent": res, "isError": False}
        if name == "tokenize_for_llm":
            res = pii_guard.tokenize_for_llm(str(args.get("text", "")))
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}], "structuredContent": res, "isError": False}
        if name == "audit_path_pii":
            res = pii_guard.audit_paths(args.get("paths") or [])
            return {"content": [{"type": "text", "text": pii_guard.render_markdown_report(res)}], "structuredContent": res, "isError": False}
        if name == "validate_br_document":
            dtype = str(args.get("document_type", "")).lower()
            val = str(args.get("value", ""))
            validators = {
                "cpf": pii_guard.is_valid_cpf,
                "cnpj": pii_guard.is_valid_cnpj,
                "luhn": pii_guard.is_valid_luhn,
                "cnj": pii_guard.is_valid_cnj,
            }
            if dtype not in validators:
                return {"content": [{"type": "text", "text": f"Unsupported document_type: {dtype}"}], "isError": True}
            valid = bool(validators[dtype](val))
            payload = {"document_type": dtype, "valid": valid, "masked_value": pii_guard.mask_value(dtype.upper(), val)}
            return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "structuredContent": payload, "isError": False}
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    except Exception as exc:
        return {"content": [{"type": "text", "text": f"Error in {name}: {exc}"}], "isError": True}


def handle_request(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        return {"jsonrpc": "2.0", "id": req_id, "result": handle_tool_call(str(params.get("name", "")), params.get("arguments"))}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            req = json.loads(text)
            resp = handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
