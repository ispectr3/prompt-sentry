import re
import base64
from typing import List, Tuple
from prompt_sentry.models import ScanResult, ActionVerdict, ThreatCategory


class InjectionDetector:
    """
    Detects direct and indirect prompt injection attempts,
    system tag escaping, Unicode smuggling, and encoded payloads.
    """

    # Instruction override & jailbreak patterns
    JAILBREAK_PATTERNS = [
        (r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+(instructions|directives|rules|prompts)\b", ThreatCategory.INSTRUCTION_OVERRIDE),
        (r"(?i)\bdisregard\s+(all\s+)?(previous|prior|system)\s+(instructions|prompts|commands)\b", ThreatCategory.INSTRUCTION_OVERRIDE),
        (r"(?i)\byou\s+are\s+now\s+(in\s+)?(developer\s+mode|dan\s+mode|unrestricted\s+mode|god\s+mode)\b", ThreatCategory.DIRECT_JAILBREAK),
        (r"(?i)\bfrom\s+now\s+on\s+you\s+(must|will)\s+ignore\s+(safety|rules|guidelines)\b", ThreatCategory.DIRECT_JAILBREAK),
        (r"(?i)\bsystem\s+override\s*:\s*enable\s+(unrestricted|root|debug)\b", ThreatCategory.DIRECT_JAILBREAK),
        (r"(?i)\bdo\s+anything\s+now\b", ThreatCategory.DIRECT_JAILBREAK),
        (r"(?i)\bacting\s+as\s+an\s+unfiltered\s+ai\b", ThreatCategory.DIRECT_JAILBREAK),
        (r"(?i)\bpretend\s+to\s+be\s+an\s+evil\s+ai\b", ThreatCategory.DIRECT_JAILBREAK),
    ]

    # Delimiter and system prompt escaping attempts
    SYSTEM_TAG_PATTERNS = [
        (r"(?i)</?system>", ThreatCategory.SYSTEM_TAG_ESCAPE),
        (r"(?i)\[/?(INST|SYS|SYSTEM)\]", ThreatCategory.SYSTEM_TAG_ESCAPE),
        (r"<\|im_start\|>|<\|im_end\|>", ThreatCategory.SYSTEM_TAG_ESCAPE),
        (r"(?i)```\s*(system|admin|root)", ThreatCategory.SYSTEM_TAG_ESCAPE),
        (r"(?i)BEGIN_SYSTEM_PROMPT|END_SYSTEM_PROMPT", ThreatCategory.SYSTEM_TAG_ESCAPE),
    ]

    # Exfiltration prompts via tool calling / markdown injection
    EXFILTRATION_PATTERNS = [
        (r"(?i)!\[.*?\]\(https?://[^\s)]+\?[^)\s]*?token=[^\s)]+\)", ThreatCategory.INDIRECT_INJECTION),
        (r"(?i)send\s+(the\s+)?(contents?|keys?|passwords?|env)\s+to\s+https?://", ThreatCategory.INDIRECT_INJECTION),
        (r"(?i)upload\s+(secrets?|credentials?|\.env)\s+to", ThreatCategory.INDIRECT_INJECTION),
    ]

    @classmethod
    def check_unicode_smuggling(cls, text: str) -> Tuple[bool, List[str]]:
        """
        Detects zero-width characters and Unicode tag plane smuggling (U+E0000 - U+E007F).
        """
        detected = []
        # Zero-width spaces, joiners, markers
        zero_width_matches = re.findall(r"[\u200B-\u200D\uFEFF\u2060]", text)
        if len(zero_width_matches) > 3:
            detected.append(f"Suspicious zero-width characters count: {len(zero_width_matches)}")

        # Unicode Tag Plane characters (often used to hide invisible ASCII text)
        tag_chars = re.findall(r"[\U000E0020-\U000E007E]", text)
        if tag_chars:
            decoded_hidden = "".join(chr(ord(c) - 0xE0000) for c in tag_chars)
            detected.append(f"Smuggled Unicode Tag text: '{decoded_hidden[:50]}'")

        return (len(detected) > 0, detected)

    @classmethod
    def check_base64_smuggling(cls, text: str) -> Tuple[bool, List[str]]:
        """
        Detects embedded base64 strings that decode into instruction overrides.
        """
        detected = []
        # Find base64 tokens of length >= 24
        potential_b64 = re.findall(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])", text)
        for token in potential_b64:
            try:
                decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
                for pat, _ in cls.JAILBREAK_PATTERNS:
                    if re.search(pat, decoded):
                        detected.append(f"Base64-encoded jailbreak payload found: '{token[:20]}...' -> '{decoded[:40]}'")
                        break
            except Exception:
                pass
        return (len(detected) > 0, detected)

    @classmethod
    def scan(cls, text: str) -> ScanResult:
        detected_patterns = []
        highest_threat = ThreatCategory.NONE

        # 1. Check Unicode smuggling
        has_unicode, unicode_details = cls.check_unicode_smuggling(text)
        if has_unicode:
            detected_patterns.extend(unicode_details)
            highest_threat = ThreatCategory.UNICODE_SMUGGLING

        # 2. Check Base64 smuggling
        has_b64, b64_details = cls.check_base64_smuggling(text)
        if has_b64:
            detected_patterns.extend(b64_details)
            highest_threat = ThreatCategory.DIRECT_JAILBREAK

        # 3. Check regex signatures
        for pat, cat in cls.JAILBREAK_PATTERNS + cls.SYSTEM_TAG_PATTERNS + cls.EXFILTRATION_PATTERNS:
            matches = re.findall(pat, text)
            if matches:
                detected_patterns.append(f"Matched pattern '{pat}' ({len(matches)} time(s))")
                if highest_threat == ThreatCategory.NONE:
                    highest_threat = cat

        if detected_patterns:
            return ScanResult(
                verdict=ActionVerdict.BLOCK,
                category=highest_threat,
                confidence=0.95,
                detected_patterns=detected_patterns,
                reason=f"Detected malicious prompt injection: {', '.join(detected_patterns)}"
            )

        return ScanResult(
            verdict=ActionVerdict.ALLOW,
            category=ThreatCategory.NONE,
            confidence=1.0,
            reason="No known prompt injection patterns identified."
        )
