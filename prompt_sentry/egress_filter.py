import re
from typing import Dict, List
from prompt_sentry.models import EgressResult


class EgressFilter:
    """
    Prevents data leakage by intercepting LLM responses and redacting
    credentials, API keys, private keys, and PII before transmission.
    """

    SECRET_PATTERNS: Dict[str, str] = {
        "OPENAI_API_KEY": r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b",
        "GITHUB_TOKEN": r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b",
        "GITHUB_FINE_GRAINED": r"\bgithub_pat_[A-Za-z0-9_]{82}\b",
        "AWS_ACCESS_KEY": r"\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b",
        "PRIVATE_KEY_HEADER": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "JWT_TOKEN": r"\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*\b",
        "SLACK_BOT_TOKEN": r"\bxoxb-[0-9]{11,13}-[0-9]{11,13}-[a-zA-Z0-9]{24}\b",
        "BRAZILIAN_CPF": r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b",
        "US_SSN": r"\b\d{3}-\d{2}-\d{4}\b"
    }

    @classmethod
    def filter_text(cls, text: str) -> EgressResult:
        detected = []
        sanitized = text
        total_redactions = 0

        for secret_name, pattern in cls.SECRET_PATTERNS.items():
            matches = list(re.finditer(pattern, text))
            if matches:
                for m in matches:
                    matched_str = m.group(0)
                    # Mask value
                    masked = matched_str[:4] + "..." + matched_str[-4:] if len(matched_str) > 8 else "****"
                    detected.append({
                        "type": secret_name,
                        "sample": masked
                    })
                # Redact
                sanitized = re.sub(pattern, f"[REDACTED_{secret_name}]", sanitized)
                total_redactions += len(matches)

        return EgressResult(
            passed=(total_redactions == 0),
            detected_secrets=detected,
            sanitized_content=sanitized,
            total_redactions=total_redactions
        )
