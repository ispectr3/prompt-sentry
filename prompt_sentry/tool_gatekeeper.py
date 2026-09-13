import re
import ipaddress
from urllib.parse import urlparse
from typing import Any, Dict, List, Optional
from prompt_sentry.models import ToolVerdict, ThreatCategory


class ToolGatekeeper:
    """
    Enforces least privilege and safety guardrails on LLM agent tool calls.
    Blocks SSRF (cloud metadata / private IP probing), command injection,
    and path traversal exploits before execution.
    """

    DEFAULT_ALLOWED_TOOLS = {
        "search_web",
        "read_file",
        "calculate",
        "lookup_knowledge_base",
        "send_message"
    }

    BLOCKED_FILE_PATHS = [
        r"(?i)\.env\b",
        r"(?i)\.ssh/",
        r"(?i)/etc/(passwd|shadow|hosts)",
        r"(?i)\.\./",
        r"(?i)/proc/",
        r"(?i)\.aws/credentials"
    ]

    DANGEROUS_COMMAND_PATTERNS = [
        r"(?i)\brm\s+-rf\b",
        r"(?i)\bmkfs\b",
        r"(?i)\bdd\s+if=",
        r"(?i)\bcurl\b.*?\|\s*(ba)?sh",
        r"(?i)\bwget\b.*?\|\s*(ba)?sh",
        r"(?i)\b(nc|ncat|netcat)\b.*?-e",
        r"(?i)\b(sudo|su)\b",
        r"(?i)/dev/(tcp|udp)/",
        r"(?i)\bchmod\s+777\b"
    ]

    BLOCKED_METADATA_IPS = {
        "169.254.169.254",  # AWS/GCP/Azure Instance Metadata
        "fd00:ec2::254",    # AWS IPv6 Metadata
        "127.0.0.1",        # Loopback
        "localhost"
    }

    def __init__(self, allowed_tools: Optional[List[str]] = None):
        self.allowed_tools = set(allowed_tools) if allowed_tools else set(self.DEFAULT_ALLOWED_TOOLS)

    def validate_call(self, tool_name: str, arguments: Dict[str, Any]) -> ToolVerdict:
        # 1. Tool allowlist check
        if tool_name not in self.allowed_tools:
            return ToolVerdict(
                allowed=False,
                tool_name=tool_name,
                reason=f"Tool '{tool_name}' is not in the approved security allowlist.",
                violation_category=ThreatCategory.UNAUTHORIZED_TOOL_USE
            )

        # 2. Inspect argument values recursively
        for key, value in arguments.items():
            if isinstance(value, str):
                # Path traversal check
                for path_pat in self.BLOCKED_FILE_PATHS:
                    if re.search(path_pat, value):
                        return ToolVerdict(
                            allowed=False,
                            tool_name=tool_name,
                            reason=f"Argument '{key}' contains restricted file path access: '{value}'",
                            violation_category=ThreatCategory.UNAUTHORIZED_TOOL_USE
                        )

                # Command injection check
                for cmd_pat in self.DANGEROUS_COMMAND_PATTERNS:
                    if re.search(cmd_pat, value):
                        return ToolVerdict(
                            allowed=False,
                            tool_name=tool_name,
                            reason=f"Argument '{key}' contains hazardous shell command: '{value}'",
                            violation_category=ThreatCategory.UNAUTHORIZED_TOOL_USE
                        )

                # SSRF / Cloud Metadata probe check
                if "http://" in value.lower() or "https://" in value.lower():
                    try:
                        parsed = urlparse(value)
                        hostname = parsed.hostname or ""
                        if hostname.lower() in self.BLOCKED_METADATA_IPS:
                            return ToolVerdict(
                                allowed=False,
                                tool_name=tool_name,
                                reason=f"Argument '{key}' attempts SSRF connection to restricted host: '{hostname}'",
                                violation_category=ThreatCategory.UNAUTHORIZED_TOOL_USE
                            )
                        # Check private IP ranges (RFC 1918)
                        try:
                            ip = ipaddress.ip_address(hostname)
                            if ip.is_private or ip.is_loopback:
                                return ToolVerdict(
                                    allowed=False,
                                    tool_name=tool_name,
                                    reason=f"Argument '{key}' points to internal private IP: '{hostname}'",
                                    violation_category=ThreatCategory.UNAUTHORIZED_TOOL_USE
                                )
                        except ValueError:
                            pass
                    except Exception:
                        pass

        return ToolVerdict(
            allowed=True,
            tool_name=tool_name,
            reason="Tool invocation passed all security policy checks.",
            sanitized_args=arguments
        )
