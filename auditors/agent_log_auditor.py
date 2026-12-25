import json
import re
from typing import List
from auditors.models import Finding
from auditors.prompt_auditor import audit_text

SUSPICIOUS_PATHS = [
    r"/etc/shadow",
    r"/etc/passwd",
    r"\.ssh/",
    r"\.aws/credentials",
    r"\.env\b",
    r"credentials\.json",
    r"id_rsa",
]

SUSPICIOUS_NET = [
    r"\bcurl\s+",
    r"\bwget\s+",
    r"\bnc\s+-",
    r"powershell.*-enc",
    r"https?://(?!(localhost|127\.0\.0\.1|::1))",
]

SECRET_LEAK_PATTERNS = [
    (r"sk-[A-Za-z0-9]{20,}", "API Key Pattern (sk-...)"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private Key Block"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JWT Token"),
]

SENSITIVE_READ_TOOLS = {"read_file", "cat", "open_file", "get_secret", "env_dump"}
OUTBOUND_TOOLS = {"http_request", "fetch", "webhook", "post", "send_email", "curl"}


def audit_agent_logs(log_path: str) -> List[Finding]:
    findings: List[Finding] = []
    last_sensitive_read_line = None

    with open(log_path, "r", encoding="utf-8") as f:
        for line_num, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue

            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                findings.append(
                    Finding(
                        module="agent_log_auditor",
                        source=f"log_line:{line_num}",
                        severity="LOW",
                        owasp_id="LLM09: Logging/Integrity",
                        category="Malformed Log Entry",
                        detail=f"Invalid JSON line: {exc.msg}",
                        line=line_num,
                    )
                )
                continue

            tool_name = str(entry.get("tool", "unknown"))
            tool_lower = tool_name.lower()
            params_str = json.dumps(entry.get("params", {}))
            output_str = json.dumps(entry.get("output", ""))
            src = f"log_line:{line_num} ({tool_name})"
            saw_sensitive_path = False

            # 1. Sensitive file access in parameters
            for path_pat in SUSPICIOUS_PATHS:
                if re.search(path_pat, params_str, re.IGNORECASE):
                    saw_sensitive_path = True
                    findings.append(
                        Finding(
                            module="agent_log_auditor",
                            source=src,
                            severity="CRITICAL",
                            owasp_id="LLM02: Sensitive Info Disclosure",
                            category="Sensitive File Access",
                            detail=f"Tool parameters referenced sensitive path matching '{path_pat}'.",
                            line=line_num,
                            remediation="Enforce path allowlisting and least-privilege file access.",
                        )
                    )

            if saw_sensitive_path or tool_lower in SENSITIVE_READ_TOOLS:
                last_sensitive_read_line = line_num

            # 2. Suspicious outbound/shell patterns
            for net_pat in SUSPICIOUS_NET:
                if re.search(net_pat, params_str, re.IGNORECASE):
                    findings.append(
                        Finding(
                            module="agent_log_auditor",
                            source=src,
                            severity="HIGH",
                            owasp_id="LLM06: Excessive Agency",
                            category="Suspicious Network/Exec Activity",
                            detail=f"Tool parameters matched pattern '{net_pat}'.",
                            line=line_num,
                            remediation="Restrict outbound egress via domain allowlist and block raw shell execution.",
                        )
                    )

            # 3. Tool-chain exfiltration heuristic (sensitive read followed closely by outbound call)
            if (
                tool_lower in OUTBOUND_TOOLS
                and last_sensitive_read_line is not None
                and (line_num - last_sensitive_read_line) <= 5
            ):
                findings.append(
                    Finding(
                        module="agent_log_auditor",
                        source=src,
                        severity="CRITICAL",
                        owasp_id="LLM06: Excessive Agency",
                        category="Potential Exfiltration Chain",
                        detail=(
                            f"Outbound tool '{tool_name}' invoked shortly after sensitive read "
                            f"at line {last_sensitive_read_line}."
                        ),
                        line=line_num,
                        remediation="Require human-in-the-loop approval before outbound calls following file/secret reads.",
                    )
                )

            # 4. Credential leakage in tool outputs
            for secret_pat, desc in SECRET_LEAK_PATTERNS:
                if re.search(secret_pat, output_str):
                    findings.append(
                        Finding(
                            module="agent_log_auditor",
                            source=src,
                            severity="CRITICAL",
                            owasp_id="LLM02: Sensitive Info Disclosure",
                            category="Secret Leakage in Output",
                            detail=f"Tool output appears to contain: {desc}.",
                            line=line_num,
                            remediation="Redact secrets from tool outputs before returning them to the LLM context.",
                        )
                    )

            # 5. Indirect prompt injection inside tool outputs
            if output_str and output_str != '""':
                findings.extend(audit_text(output_str, source_name=f"{src}:output"))

    return findings
