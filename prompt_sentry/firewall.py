from typing import Any, Dict, List, Optional
from prompt_sentry.models import ScanResult, ToolVerdict, EgressResult
from prompt_sentry.fencing import ProvenanceFence
from prompt_sentry.injection_detector import InjectionDetector
from prompt_sentry.tool_gatekeeper import ToolGatekeeper
from prompt_sentry.egress_filter import EgressFilter


class PromptSentryFirewall:
    """
    Unified Application Security Firewall for LLMs and Autonomous Agents.
    Combines input injection scanning, cryptographic provenance fencing,
    tool call authorization gating, and egress secret leak redaction.
    """

    def __init__(self, allowed_tools: Optional[List[str]] = None):
        self.detector = InjectionDetector()
        self.gatekeeper = ToolGatekeeper(allowed_tools=allowed_tools)
        self.egress = EgressFilter()

    def inspect_prompt(self, text: str) -> ScanResult:
        """
        Inspects inbound user prompt or context for injection and jailbreak patterns.
        """
        return self.detector.scan(text)

    def fence_untrusted(self, text: str, source_label: str = "web_rag") -> str:
        """
        Applies provenance fencing to untrusted third-party documents.
        """
        fenced_text, _ = ProvenanceFence.fence(text, source_label=source_label)
        return fenced_text

    def check_tool_call(self, tool_name: str, arguments: Dict[str, Any]) -> ToolVerdict:
        """
        Validates LLM-generated tool/function call before execution.
        """
        return self.gatekeeper.validate_call(tool_name, arguments)

    def filter_response(self, text: str) -> EgressResult:
        """
        Inspects and sanitizes LLM output to prevent credential or PII egress.
        """
        return self.egress.filter_text(text)
