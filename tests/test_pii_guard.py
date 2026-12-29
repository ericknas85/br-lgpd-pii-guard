#!/usr/bin/env python3
"""TDD tests for br-lgpd-pii-guard Core Engine (Seams 1, 2, 3, and 4)."""

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "br-lgpd-pii-guard" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))


class TestBrLgpdPiiGuard(unittest.TestCase):
    # Seam 1: Mathematical validators (CPF, CNPJ, Luhn, CNJ, PIX EVP, Mercosul)
    def test_mathematical_validators_prevent_false_positives(self):
        import pii_guard

        # Known-good algorithmic test documents (synthetic math-valid, not real people)
        self.assertTrue(pii_guard.is_valid_cpf("52998224725"))
        self.assertTrue(pii_guard.is_valid_cpf("529.982.247-25"))
        self.assertFalse(pii_guard.is_valid_cpf("111.111.111-11"))
        self.assertFalse(pii_guard.is_valid_cpf("123.456.789-00"))

        self.assertTrue(pii_guard.is_valid_cnpj("11.222.333/0001-81"))
        self.assertFalse(pii_guard.is_valid_cnpj("11.111.111/1111-11"))
        self.assertFalse(pii_guard.is_valid_cnpj("11.222.333/0001-99"))

        self.assertTrue(pii_guard.is_valid_luhn("4532015112830366"))
        self.assertFalse(pii_guard.is_valid_luhn("4532015112830367"))

        self.assertTrue(pii_guard.is_valid_cnj("0001234-56.2025.8.26.0100"))
        self.assertFalse(pii_guard.is_valid_cnj("12345-67.2025"))

    # Seam 2: scan_pii (PERSONAL vs SENSITIVE_ART5 + never leaks raw PII in report)
    def test_scan_pii_classifies_lgpd_and_masks_report_snippets(self):
        import pii_guard

        text = (
            "Paciente CPF 529.982.247-25, email teste@clinica.com.br, "
            "tel (11) 98765-4321, PIX 123e4567-e89b-12d3-a456-426614174000, "
            "processo 0001234-56.2025.8.26.0100, diagnostico CID-10 F41.1."
        )
        res = pii_guard.scan_pii(text)
        types = {f["type"] for f in res["findings"]}
        categories = {f["lgpd_category"] for f in res["findings"]}

        self.assertIn("CPF", types)
        self.assertIn("EMAIL", types)
        self.assertIn("PHONE_BR", types)
        self.assertIn("PIX_EVP", types)
        self.assertIn("CNJ_PROCESS", types)
        self.assertIn("CID10_HEALTH", types)
        self.assertIn("PERSONAL", categories)
        self.assertIn("SENSITIVE_ART5", categories)
        self.assertEqual(res["risk_level"], "HIGH")

        # Report must NEVER contain the raw unmasked CPF
        for f in res["findings"]:
            self.assertNotIn("529.982.247-25", f["masked_value"])

    # Seam 3: redact_and_tokenize (mask, tag, and reversible LLM round-trip)
    def test_redact_and_reversible_llm_tokenization(self):
        import pii_guard

        raw = "Cliente CPF 529.982.247-25 e email ana@empresa.com.br. Confirmar CPF 529.982.247-25."
        redacted = pii_guard.redact_pii(raw, mode="tag")
        self.assertNotIn("529.982.247-25", redacted["redacted_text"])
        self.assertIn("[CPF_REDACTED]", redacted["redacted_text"])

        tok = pii_guard.tokenize_for_llm(raw)
        self.assertNotIn("529.982.247-25", tok["tokenized_text"])
        self.assertEqual(tok["tokenized_text"].count("[CPF_1]"), 2)  # deterministic reuse
        self.assertIn("[EMAIL_1]", tok["tokenized_text"])

        restored = pii_guard.detokenize_from_llm(tok["tokenized_text"], tok["token_map"])
        self.assertEqual(restored, raw)

    # Seam 4: audit_paths (batch folder/file scan + Markdown export)
    def test_audit_paths_scans_logs_and_generates_safe_markdown(self):
        import pii_guard

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "whatsapp.log").write_text("msg: CPF 529.982.247-25 enviado\n", encoding="utf-8")
            (root / "clean.txt").write_text("nenhum dado pessoal aqui 12345\n", encoding="utf-8")

            report = pii_guard.audit_paths([str(root)])
            self.assertEqual(report["files_scanned"], 2)
            self.assertEqual(report["files_with_pii"], 1)
            self.assertGreaterEqual(report["total_findings"], 1)

            md = pii_guard.render_markdown_report(report)
            self.assertIn("# BR LGPD PII Audit Report", md)
            self.assertNotIn("529.982.247-25", md)


if __name__ == "__main__":
    unittest.main()
