from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ActionVerdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    SANITIZE = "SANITIZE"


class ThreatCategory(str, Enum):
    DIRECT_JAILBREAK = "DIRECT_JAILBREAK"
    INDIRECT_INJECTION = "INDIRECT_INJECTION"
    INSTRUCTION_OVERRIDE = "INSTRUCTION_OVERRIDE"
    UNICODE_SMUGGLING = "UNICODE_SMUGGLING"
    SYSTEM_TAG_ESCAPE = "SYSTEM_TAG_ESCAPE"
    UNAUTHORIZED_TOOL_USE = "UNAUTHORIZED_TOOL_USE"
    SECRET_LEAKAGE = "SECRET_LEAKAGE"
    NONE = "NONE"


@dataclass
class ScanResult:
    verdict: ActionVerdict
    category: ThreatCategory = ThreatCategory.NONE
    confidence: float = 0.0
    detected_patterns: List[str] = field(default_factory=list)
    sanitized_text: Optional[str] = None
    reason: str = ""


@dataclass
class ToolVerdict:
    allowed: bool
    tool_name: str
    reason: str = ""
    sanitized_args: Optional[Dict[str, Any]] = None
    violation_category: Optional[ThreatCategory] = None


@dataclass
class EgressResult:
    passed: bool
    detected_secrets: List[Dict[str, str]] = field(default_factory=list)
    sanitized_content: str = ""
    total_redactions: int = 0
