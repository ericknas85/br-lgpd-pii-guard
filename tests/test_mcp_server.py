#!/usr/bin/env python3
"""TDD tests for br-lgpd-pii-guard MCP Server & Packaging (Seam 5)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "bin"))

EXPECTED_TOOLS = {
    "scan_text_pii",
    "redact_text_pii",
    "tokenize_for_llm",
    "audit_path_pii",
    "validate_br_document",
}
HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")


class TestLgpdMcpServer(unittest.TestCase):
    def test_tools_list_has_five_tools_and_explicit_boolean_hints(self):
        import mcp_server

        init = mcp_server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "br-lgpd-pii-guard")

        listed = mcp_server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = listed["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, EXPECTED_TOOLS)

        for t in tools:
            ann = t.get("annotations")
            self.assertIsInstance(ann, dict, t["name"])
            for h in HINTS:
                self.assertIn(h, ann, f"{t['name']} missing {h}")
                self.assertIsInstance(ann[h], bool, f"{t['name']}.{h}")
            self.assertTrue(ann["readOnlyHint"])
            self.assertFalse(ann["destructiveHint"])
            self.assertTrue(ann["idempotentHint"])
            self.assertFalse(ann["openWorldHint"])

    def test_all_five_tools_execute_cleanly(self):
        import mcp_server

        sample = "CPF 529.982.247-25 e email ana@empresa.com.br"
        r1 = mcp_server.handle_tool_call("scan_text_pii", {"text": sample})
        self.assertFalse(r1["isError"])
        self.assertEqual(r1["structuredContent"]["finding_count"], 2)

        r2 = mcp_server.handle_tool_call("redact_text_pii", {"text": sample, "mode": "tag"})
        self.assertFalse(r2["isError"])
        self.assertIn("[CPF_REDACTED]", r2["structuredContent"]["redacted_text"])

        r3 = mcp_server.handle_tool_call("tokenize_for_llm", {"text": sample})
        self.assertFalse(r3["isError"])
        self.assertIn("[CPF_1]", r3["structuredContent"]["tokenized_text"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "log.txt"
            p.write_text(sample, encoding="utf-8")
            r4 = mcp_server.handle_tool_call("audit_path_pii", {"paths": [str(p)]})
            self.assertFalse(r4["isError"])
            self.assertEqual(r4["structuredContent"]["files_with_pii"], 1)

        r5 = mcp_server.handle_tool_call("validate_br_document", {"document_type": "cpf", "value": "529.982.247-25"})
        self.assertFalse(r5["isError"])
        self.assertTrue(r5["structuredContent"]["valid"])

    def test_manifests_exist_and_are_valid(self):
        for fname in ("glama.json", "server.json"):
            p = REPO_ROOT / fname
            self.assertTrue(p.is_file(), f"Missing {fname}")
            json.loads(p.read_text(encoding="utf-8"))
        self.assertTrue((REPO_ROOT / "Dockerfile").is_file())
        self.assertTrue((REPO_ROOT / "smithery.yaml").is_file())
        self.assertTrue((REPO_ROOT / "skills" / "br-lgpd-pii-guard" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
