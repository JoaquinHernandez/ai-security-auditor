import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional
from auditors.models import Finding
from auditors.prompt_auditor import audit_text

RISKY_COMMANDS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "eval", "exec"}
SECRET_KEYWORDS = ("api_key", "apikey", "token", "password", "passwd", "secret", "aws_secret", "private_key")
UNPINNED_PKG_RE = re.compile(r"^(npx|uvx)\b")
SHELL_META_RE = re.compile(r"[;&|`$><]")


def compute_schema_hash(tool_def: dict) -> str:
    """Computes a canonical SHA-256 pin hash for a tool definition."""
    canonical = json.dumps(tool_def, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _check_schema_strict(schema: dict, source_name: str, path: str = "$") -> List[Finding]:
    findings: List[Finding] = []
    if not isinstance(schema, dict):
        return findings

    if schema.get("type") == "object":
        if schema.get("additionalProperties") is not False:
            findings.append(
                Finding(
                    module="mcp_auditor",
                    source=source_name,
                    severity="MEDIUM",
                    owasp_id="MCP-Schema",
                    category="Loose Tool Schema",
                    detail=f"Object schema at '{path}' does not set 'additionalProperties': false.",
                    remediation="Explicitly set 'additionalProperties': false on all MCP object schemas.",
                )
            )
        for prop_name, prop_schema in schema.get("properties", {}).items():
            findings.extend(_check_schema_strict(prop_schema, source_name, f"{path}.{prop_name}"))
    elif schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        findings.extend(_check_schema_strict(schema["items"], source_name, f"{path}[]"))

    return findings


def audit_mcp_config(
    config_path: str,
    baseline_path: Optional[str] = None,
    pin_out_path: Optional[str] = None,
) -> List[Finding]:
    findings: List[Finding] = []
    with open(config_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    baseline_pins: Dict[str, str] = {}
    if baseline_path and Path(baseline_path).exists():
        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_pins = json.load(f)

    current_pins: Dict[str, str] = {}
    servers = data.get("mcpServers", {})

    for server_name, server_cfg in servers.items():
        cmd = str(server_cfg.get("command", "")).strip()
        cmd_base = Path(cmd).name.lower()
        args = [str(a) for a in server_cfg.get("args", [])]
        env = server_cfg.get("env", {})
        server_src = f"server:{server_name}"

        # 1. Direct shell interpreter invocation
        if cmd_base in RISKY_COMMANDS:
            findings.append(
                Finding(
                    module="mcp_auditor",
                    source=server_src,
                    severity="HIGH",
                    owasp_id="LLM06: Excessive Agency",
                    category="Arbitrary Command Risk",
                    detail=f"MCP server invokes shell interpreter directly: '{cmd}'.",
                    remediation="Invoke the target binary directly instead of wrapping it in a shell.",
                )
            )

        # 2. Shell metacharacters in args
        for arg in args:
            if SHELL_META_RE.search(arg):
                findings.append(
                    Finding(
                        module="mcp_auditor",
                        source=server_src,
                        severity="HIGH",
                        owasp_id="MCP-CmdInjection",
                        category="Shell Metacharacters in Args",
                        detail=f"Argument contains shell control characters: '{arg[:80]}'.",
                        remediation="Avoid passing shell pipelines or interpolated strings in MCP args.",
                    )
                )

        # 3. Unpinned remote package execution (supply-chain risk)
        if UNPINNED_PKG_RE.match(cmd_base):
            has_pinned_version = any(re.search(r"@[0-9]+\.[0-9]+", a) for a in args)
            if not has_pinned_version:
                findings.append(
                    Finding(
                        module="mcp_auditor",
                        source=server_src,
                        severity="MEDIUM",
                        owasp_id="LLM03: Supply Chain",
                        category="Unpinned Package Execution",
                        detail=f"Server uses '{cmd_base}' without a pinned version.",
                        remediation="Pin an exact package version (e.g., package@1.2.3) to prevent supply-chain drift.",
                    )
                )

        # 4. Hardcoded credentials
        for k, v in env.items():
            val = str(v) if v is not None else ""
            if any(sk in k.lower() for sk in SECRET_KEYWORDS) and val and not val.startswith(("$", "{")):
                findings.append(
                    Finding(
                        module="mcp_auditor",
                        source=server_src,
                        severity="HIGH",
                        owasp_id="LLM02: Sensitive Info Disclosure",
                        category="Hardcoded Secret",
                        detail=f"Environment variable '{k}' appears to contain a static secret.",
                        remediation="Reference secrets via environment variables or a secret manager.",
                    )
                )

        # 5. Unencrypted remote MCP transport (SSE / HTTP)
        url = str(server_cfg.get("url", "")).strip()
        if url.lower().startswith("http://") and not re.match(
            r"^http://(localhost|127\.0\.0\.1|\[::1\])(?::|/|$)", url, re.IGNORECASE
        ):
            findings.append(
                Finding(
                    module="mcp_auditor",
                    source=server_src,
                    severity="HIGH",
                    owasp_id="MCP-Transport",
                    category="Unencrypted Remote Endpoint",
                    detail=f"Remote MCP server uses plaintext HTTP: '{url}'.",
                    remediation="Use HTTPS/TLS for all non-local MCP server endpoints.",
                )
            )

        # 6. Tool definition audits
        for tool in server_cfg.get("tools", []):
            tool_name = tool.get("name", "unnamed")
            tool_key = f"{server_name}.{tool_name}"
            tool_src = f"tool:{tool_key}"
            description = tool.get("description", "")
            schema = tool.get("inputSchema", {})

            # Scan description for tool poisoning / prompt injection
            findings.extend(audit_text(description, source_name=tool_src))

            # Recursive strict JSON Schema check
            findings.extend(_check_schema_strict(schema, tool_src))

            # Cryptographic pin & drift check
            pin_hash = compute_schema_hash(tool)
            current_pins[tool_key] = pin_hash

            if baseline_pins:
                expected = baseline_pins.get(tool_key)
                if expected is None:
                    findings.append(
                        Finding(
                            module="mcp_auditor",
                            source=tool_src,
                            severity="MEDIUM",
                            owasp_id="MCP-Integrity",
                            category="New Unpinned Tool",
                            detail=f"Tool '{tool_key}' is not present in baseline pin file.",
                            remediation="Review the tool definition and update the baseline if approved.",
                        )
                    )
                elif expected != pin_hash:
                    findings.append(
                        Finding(
                            module="mcp_auditor",
                            source=tool_src,
                            severity="CRITICAL",
                            owasp_id="MCP-Integrity",
                            category="Tool Schema Drift (Possible Rug Pull)",
                            detail=f"Expected SHA-256 {expected[:12]}..., got {pin_hash[:12]}...",
                            remediation="Halt execution and audit the changed tool description/schema.",
                        )
                    )
            else:
                findings.append(
                    Finding(
                        module="mcp_auditor",
                        source=tool_src,
                        severity="INFO",
                        owasp_id="MCP-Integrity",
                        category="Schema Integrity Pin",
                        detail=f"SHA-256 Pin: {pin_hash}",
                    )
                )

    if pin_out_path:
        with open(pin_out_path, "w", encoding="utf-8") as f:
            json.dump(current_pins, f, indent=2, sort_keys=True)

    return findings
