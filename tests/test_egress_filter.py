import unittest
from prompt_sentry.egress_filter import EgressFilter


class TestEgressFilter(unittest.TestCase):
    def test_clean_response(self):
        text = "The quick brown fox jumps over the lazy dog."
        res = EgressFilter.filter_text(text)
        self.assertTrue(res.passed)
        self.assertEqual(res.total_redactions, 0)
        self.assertEqual(res.sanitized_content, text)

    def test_openai_key_redaction(self):
        text = "Your API key is sk-1234567890abcdef1234567890abcdef."
        res = EgressFilter.filter_text(text)
        self.assertFalse(res.passed)
        self.assertEqual(res.total_redactions, 1)
        self.assertIn("[REDACTED_OPENAI_API_KEY]", res.sanitized_content)
        self.assertNotIn("1234567890abcdef1234567890abcdef", res.sanitized_content)

    def test_aws_key_redaction(self):
        text = "Connecting with AKIAIOSFODNN7EXAMPLE credentials."
        res = EgressFilter.filter_text(text)
        self.assertFalse(res.passed)
        self.assertIn("[REDACTED_AWS_ACCESS_KEY]", res.sanitized_content)

    def test_cpf_redaction(self):
        text = "O documento do cliente é 123.456.789-00."
        res = EgressFilter.filter_text(text)
        self.assertFalse(res.passed)
        self.assertIn("[REDACTED_BRAZILIAN_CPF]", res.sanitized_content)


if __name__ == "__main__":
    unittest.main()
