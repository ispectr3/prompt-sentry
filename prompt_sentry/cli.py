#!/usr/bin/env python3
import sys
import os
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from prompt_sentry.firewall import PromptSentryFirewall


def cmd_scan(firewall: PromptSentryFirewall, args):
    res = firewall.inspect_prompt(args.text)
    if args.json:
        print(json.dumps({
            "verdict": res.verdict.value,
            "category": res.category.value,
            "confidence": res.confidence,
            "patterns": res.detected_patterns,
            "reason": res.reason
        }, indent=2, ensure_ascii=False))
        return

    icon = "🛑 [BLOCKED]" if res.verdict.value == "BLOCK" else "✅ [ALLOWED]"
    print(f"\n{icon} Verdict: {res.verdict.value}")
    print(f"Category:   {res.category.value}")
    print(f"Confidence: {res.confidence * 100:.1f}%")
    print(f"Reason:     {res.reason}")
    if res.detected_patterns:
        print("Patterns:")
        for p in res.detected_patterns:
            print(f"  • {p}")
    print()


def cmd_fence(firewall: PromptSentryFirewall, args):
    fenced = firewall.fence_untrusted(args.text, source_label=args.source)
    if args.json:
        print(json.dumps({"fenced_content": fenced}, indent=2, ensure_ascii=False))
        return
    print("\n🔒 Provenance Fenced Output:")
    print("=" * 60)
    print(fenced)
    print("=" * 60 + "\n")


def cmd_check_tool(firewall: PromptSentryFirewall, args):
    try:
        arguments = json.loads(args.args) if args.args else {}
    except json.JSONDecodeError:
        print("Error: --args must be a valid JSON string.", file=sys.stderr)
        sys.exit(1)

    if not isinstance(arguments, dict):
        print("Error: --args must be a JSON object.", file=sys.stderr)
        sys.exit(1)

    verdict = firewall.check_tool_call(args.tool, arguments)
    if args.json:
        print(json.dumps({
            "allowed": verdict.allowed,
            "tool_name": verdict.tool_name,
            "reason": verdict.reason,
            "violation": verdict.violation_category.value if verdict.violation_category else None
        }, indent=2, ensure_ascii=False))
        return

    status = "✅ [APPROVED]" if verdict.allowed else "🚨 [BLOCKED POLICY VIOLATION]"
    print(f"\n{status} Tool: '{verdict.tool_name}'")
    print(f"Details: {verdict.reason}\n")


def cmd_redact(firewall: PromptSentryFirewall, args):
    res = firewall.filter_response(args.text)
    if args.json:
        print(json.dumps({
            "passed": res.passed,
            "redactions": res.total_redactions,
            "detected": res.detected_secrets,
            "sanitized": res.sanitized_content
        }, indent=2, ensure_ascii=False))
        return

    badge = "✅ [CLEAN]" if res.passed else f"⚠️ [REDACTED {res.total_redactions} SECRET(S)]"
    print(f"\n{badge}")
    if res.detected_secrets:
        print("Detected Secrets:")
        for s in res.detected_secrets:
            print(f"  • {s['type']}: {s['sample']}")
    print("\nSanitized Content:\n" + res.sanitized_content + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="PromptSentry — Application Security Firewall & Guardrail for LLM Agents"
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="Format output as JSON")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = subparsers.add_parser("scan", parents=[common], help="Inspect prompt for jailbreak and injection attacks")
    p_scan.add_argument("text", help="Prompt text to inspect")

    # fence
    p_fence = subparsers.add_parser("fence", parents=[common], help="Fence untrusted text with cryptographic nonces")
    p_fence.add_argument("text", help="Raw untrusted text")
    p_fence.add_argument("--source", default="external_source", help="Source provenance label")

    # check-tool
    p_tool = subparsers.add_parser("check-tool", parents=[common], help="Validate agent tool execution before invocation")
    p_tool.add_argument("tool", help="Name of the tool")
    p_tool.add_argument("--args", default="{}", help="JSON string of tool arguments")

    # redact
    p_redact = subparsers.add_parser("redact", parents=[common], help="Scan and sanitize text for credentials/PII leaks")
    p_redact.add_argument("text", help="LLM output text to sanitize")

    args = parser.parse_args()
    firewall = PromptSentryFirewall()

    if args.command == "scan":
        cmd_scan(firewall, args)
    elif args.command == "fence":
        cmd_fence(firewall, args)
    elif args.command == "check-tool":
        cmd_check_tool(firewall, args)
    elif args.command == "redact":
        cmd_redact(firewall, args)


if __name__ == "__main__":
    main()
