import argparse
import json
import sys
from collections import Counter
from typing import Any, Dict, List
from auditors.models import Finding, SEVERITY_RANK
from auditors.prompt_auditor import audit_text
from auditors.mcp_auditor import audit_mcp_config
from auditors.agent_log_auditor import audit_agent_logs

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def build_sarif(findings: List[Finding]) -> Dict[str, Any]:
    """Builds a minimal SARIF v2.1.0 report for GitHub Code Scanning."""
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = f"{f.module}/{f.category}".replace(" ", "_").lower()
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f.category,
                "shortDescription": {"text": f"{f.owasp_id} - {f.category}"},
                "help": {"text": f.remediation or f.detail},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(f.severity, "note")},
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "note"),
                "message": {"text": f"[{f.severity}] ({f.owasp_id}) {f.detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source},
                            "region": {"startLine": f.line or 1},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-security-auditor",
                        "version": "1.1.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def print_summary(findings: List[Finding]) -> None:
    counts = Counter(f.severity for f in findings)
    print(f"\n=== Audit Complete: {len(findings)} findings ===")
    summary_parts = [f"{sev}: {counts.get(sev, 0)}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")]
    print(" | ".join(summary_parts))
    print("-" * 60)

    for item in findings:
        line_info = f" [L{item.line}]" if item.line else ""
        print(
            f"[{item.severity}] ({item.owasp_id}) {item.source}{line_info} "
            f"-> {item.category}: {item.detail}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="OWASP LLM & MCP Security Auditor")
    parser.add_argument("--mcp", help="Path to MCP config JSON file")
    parser.add_argument("--baseline", help="Path to baseline SHA-256 pin JSON file for MCP drift checks")
    parser.add_argument("--pin-out", help="Write current MCP tool SHA-256 pins to JSON file")
    parser.add_argument("--logs", help="Path to Agent execution log JSONL file")
    parser.add_argument("--text", help="Path to a text/prompt file to scan for injections")
    parser.add_argument("--json-out", help="Optional path to save structured JSON report")
    parser.add_argument("--sarif-out", help="Optional path to save SARIF v2.1.0 report")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Exit with code 1 if any finding meets or exceeds this severity",
    )
    args = parser.parse_args()

    if not any([args.mcp, args.logs, args.text]):
        parser.error("Provide at least one input: --mcp, --logs, or --text")

    all_findings: List[Finding] = []

    try:
        if args.mcp:
            all_findings.extend(
                audit_mcp_config(args.mcp, baseline_path=args.baseline, pin_out_path=args.pin_out)
            )
        if args.logs:
            all_findings.extend(audit_agent_logs(args.logs))
        if args.text:
            with open(args.text, "r", encoding="utf-8") as f:
                all_findings.extend(audit_text(f.read(), source_name=args.text))
    except FileNotFoundError as exc:
        print(f"Error: File not found: {exc.filename}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"Error: Invalid JSON input: {exc}", file=sys.stderr)
        return 2

    if not all_findings:
        print("No issues detected.")
        return 0

    all_findings.sort(key=lambda f: SEVERITY_RANK.get(f.severity, 0), reverse=True)
    print_summary(all_findings)

    if args.json_out:
        counts = Counter(f.severity for f in all_findings)
        report = {
            "total_findings": len(all_findings),
            "severity_counts": dict(counts),
            "findings": [f.to_dict() for f in all_findings],
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\nReport saved to {args.json_out}")

    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as f:
            json.dump(build_sarif(all_findings), f, indent=2)
        print(f"SARIF report saved to {args.sarif_out}")

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in all_findings):
            print(f"\nFailing build: found issues at or above {args.fail_on} severity.")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
