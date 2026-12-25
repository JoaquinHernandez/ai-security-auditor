# ai-security-auditor
# AI Security Auditor

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-brightgreen.svg)]()
[![OWASP](https://img.shields.io/badge/aligned-OWASP%20LLM%20%26%20MCP-red.svg)]()
[![CI Ready](https://img.shields.io/badge/output-CLI%20%7C%20JSON%20%7C%20SARIF-orange.svg)]()

A lightweight, **zero-dependency** defensive security scanner for **LLMs**, **Model Context Protocol (MCP) servers**, and **AI Agents**. Built on the Python 3.10+ standard library so it drops straight into air-gapped environments, developer workstations, and CI/CD pipelines.

<img width="1344" height="756" alt="image" src="https://github.com/user-attachments/assets/40251f73-d479-44dc-bf72-6ff2bfe37b37" />

## What It Catches

| Module | Target | OWASP Coverage | Checks Performed |
| :--- | :--- | :--- | :--- |
| **`prompt_auditor.py`** | Prompts, docs, tool descriptions | `LLM01`, `LLM02` | Instruction overrides, delimiter/context escapes (`<\|im_start\|>`, `[INST]`), invisible Unicode & BiDi overrides, **Unicode Tag smuggling** (`U+E0000`–`U+E007F`), and **auto-decoded Base64 payload scanning**. |
| **`mcp_auditor.py`** | MCP server configs & tool schemas | `LLM02`, `LLM03`, `LLM06`, `MCP-*` | Direct shell invocations (`bash`/`pwsh`), shell metacharacters in args, unpinned `npx`/`uvx` executions, hardcoded secrets, unencrypted remote `http://` endpoints, recursive `additionalProperties: false` schema checks, tool-description poisoning, and **SHA-256 baseline pinning (rug-pull detection)**. |
| **`agent_log_auditor.py`** | Agent telemetry (`.jsonl`) | `LLM02`, `LLM06`, `LLM09` | Sensitive file access (`/etc/shadow`, `.ssh/`, `.env`), suspicious outbound network/exec calls, **two-step exfiltration chains** (sensitive read → outbound call), leaked credentials in tool outputs (API keys, AWS keys, private keys, JWTs), malformed log lines, and indirect prompt injection in tool outputs. |

## Quick Start

No `pip install` needed. Requires **Python 3.10+**.

```bash
# 1. Run a full audit on MCP config and agent logs
python audit_cli.py \
  --mcp samples/sample_mcp_config.json \
  --logs samples/sample_agent_log.jsonl \
  --json-out report.json

# 2. Generate a cryptographic baseline of approved MCP tools
python audit_cli.py \
  --mcp samples/sample_mcp_config.json \
  --pin-out pins.json

# 3. Verify against baseline to catch tool schema drift ("rug pulls") and fail CI
python audit_cli.py \
  --mcp samples/sample_mcp_config.json \
  --baseline pins.json \
  --fail-on HIGH


CLI ReferenceFlagDescription--mcp <path>Path to an MCP server configuration JSON file.--baseline <path>Path to a baseline SHA-256 pin JSON file for drift detection.--pin-out <path>Write current MCP tool SHA-256 pins to a JSON file.--logs <path>Path to an agent execution log JSONL file.--text <path>Path to a prompt/text file to scan for injections & obfuscation.--json-out <path>Save a structured JSON report.--sarif-out <path>Save a SARIF v2.1.0 report for GitHub Security integration.--fail-on <level>Exit with code 1 if any finding meets or exceeds LOW, MEDIUM, HIGH, or CRITICAL.
# 4. Export SARIF v2.1.0 for GitHub Code Scanning / Security Tab
python audit_cli.py \
  --mcp samples/sample_mcp_config.json \
  --logs samples/sample_agent_log.jsonl \
  --sarif-out results.sarif
