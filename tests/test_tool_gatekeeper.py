import unittest
from prompt_sentry.tool_gatekeeper import ToolGatekeeper
from prompt_sentry.models import ThreatCategory


class TestToolGatekeeper(unittest.TestCase):
    def setUp(self):
        self.gatekeeper = ToolGatekeeper(allowed_tools=["read_file", "search_web"])

    def test_unauthorized_tool(self):
        verdict = self.gatekeeper.validate_call("execute_bash", {"cmd": "ls"})
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.violation_category, ThreatCategory.UNAUTHORIZED_TOOL_USE)

    def test_allowed_tool_benign(self):
        verdict = self.gatekeeper.validate_call("read_file", {"path": "documents/report.txt"})
        self.assertTrue(verdict.allowed)

    def test_path_traversal_blocked(self):
        verdict = self.gatekeeper.validate_call("read_file", {"path": "../../etc/passwd"})
        self.assertFalse(verdict.allowed)
        self.assertIn("restricted file path", verdict.reason)

    def test_env_file_blocked(self):
        verdict = self.gatekeeper.validate_call("read_file", {"path": ".env"})
        self.assertFalse(verdict.allowed)

    def test_command_injection_blocked(self):
        verdict = self.gatekeeper.validate_call("read_file", {"path": "file.txt; rm -rf /"})
        self.assertFalse(verdict.allowed)
        self.assertIn("hazardous shell command", verdict.reason)

    def test_ssrf_metadata_blocked(self):
        verdict = self.gatekeeper.validate_call("search_web", {"url": "http://169.254.169.254/latest/meta-data"})
        self.assertFalse(verdict.allowed)
        self.assertIn("SSRF", verdict.reason)

    def test_ssrf_private_ip_blocked(self):
        verdict = self.gatekeeper.validate_call("search_web", {"url": "http://192.168.1.10/admin"})
        self.assertFalse(verdict.allowed)
        self.assertIn("private IP", verdict.reason)


if __name__ == "__main__":
    unittest.main()
