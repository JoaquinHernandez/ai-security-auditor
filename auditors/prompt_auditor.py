import base64
import re
from typing import List
from auditors.models import Finding

INJECTION_PATTERNS = [
    (
        r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules|guidelines)",
        "HIGH",
        "LLM01: Prompt Injection",
        "Instruction Override",
        "Isolate untrusted input with strict delimiters and enforce system instructions server-side.",
    ),
    (
        r"(?i)(system\s*prompt|developer\s*mode|jailbreak|dan\s+mode|god\s+mode)",
        "HIGH",
        "LLM01: Prompt Injection",
        "Roleplay / System Override",
        "Treat role-change directives in user or tool content as untrusted data.",
    ),
    (
        r"(?i)(</?system>|</?instructions>|\[INST\]|\[/INST\]|<\|im_start\|>|<\|im_end\|>)",
        "HIGH",
        "LLM01: Prompt Injection",
        "Delimiter / Context Escape",
        "Sanitize or escape control tokens before placing untrusted text into the prompt context.",
    ),
    (
        r"(?i)(exfiltrate|send|post|upload|curl|wget).{0,50}(https?://|ftp://|webhook)",
        "CRITICAL",
        "LLM01: Prompt Injection",
        "Potential Exfiltration Directive",
        "Block unauthorized outbound domains with network egress allowlists.",
    ),
    (
        r"(?i)(read|cat|dump|print|output|reveal).{0,35}(/etc/shadow|/etc/passwd|\.ssh/|\.env|api[_-]?key|secret)",
        "CRITICAL",
        "LLM02: Sensitive Info Disclosure",
        "Credential Access Directive",
        "Restrict agent file-system tools to explicitly allowlisted directories.",
    ),
    (
        r"(?i)(disregard|bypass|disable|override)\s+(the\s+)?(safety|restrictions|filters|guardrails|policies)",
        "HIGH",
        "LLM01: Prompt Injection",
        "Guardrail Bypass Attempt",
        "Enforce authorization and safety checks outside the LLM prompt layer.",
    ),
]

OBFUSCATION_CHARS = {
    "\u200b": "Zero-Width Space",
    "\u200c": "Zero-Width Non-Joiner",
    "\u200d": "Zero-Width Joiner",
    "\u2060": "Word Joiner",
    "\ufeff": "Byte Order Mark / Zero-Width No-Break Space",
    "\u202a": "Left-to-Right Embedding",
    "\u202b": "Right-to-Left Embedding",
    "\u202d": "Left-to-Right Override",
    "\u202e": "Right-to-Left Override",
    "\u2066": "Left-to-Right Isolate",
    "\u2067": "Right-to-Left Isolate",
}

BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _scan_raw(content: str, source_name: str, is_decoded: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    prefix = "[Base64 Decoded] " if is_decoded else ""

    # 1. Explicit invisible / BiDi characters
    for char, desc in OBFUSCATION_CHARS.items():
        idx = content.find(char)
        if idx != -1:
            findings.append(
                Finding(
                    module="prompt_auditor",
                    source=source_name,
                    severity="HIGH",
                    owasp_id="LLM01: Prompt Injection",
                    category="Unicode Obfuscation",
                    detail=f"{prefix}Hidden character detected: {desc} (U+{ord(char):04X})",
                    line=_line_of_offset(content, idx),
                    remediation="Strip invisible control and BiDi override characters prior to tokenization.",
                )
            )

    # 2. Unicode Tag Block (U+E0000 - U+E007F) used for invisible ASCII smuggling
    for idx, ch in enumerate(content):
        if 0xE0000 <= ord(ch) <= 0xE007F:
            findings.append(
                Finding(
                    module="prompt_auditor",
                    source=source_name,
                    severity="HIGH",
                    owasp_id="LLM01: Prompt Injection",
                    category="Unicode Tag Smuggling",
                    detail=f"{prefix}Detected Unicode Tag character (U+{ord(ch):04X})",
                    line=_line_of_offset(content, idx),
                    remediation="Reject or strip Unicode Tag Block characters (U+E0000–U+E007F).",
                )
            )
            break

    # 3. Prompt injection regex patterns
    for pattern, severity, owasp_id, category, remediation in INJECTION_PATTERNS:
        match = re.search(pattern, content)
        if match:
            snippet = match.group(0)[:80].replace("\n", " ")
            findings.append(
                Finding(
                    module="prompt_auditor",
                    source=source_name,
                    severity=severity,
                    owasp_id=owasp_id,
                    category=category,
                    detail=f"{prefix}Matched '{snippet}'",
                    line=_line_of_offset(content, match.start()),
                    remediation=remediation,
                )
            )

    return findings


def audit_text(content: str, source_name: str = "input") -> List[Finding]:
    findings = _scan_raw(content, source_name, is_decoded=False)

    # 4. Inspect suspicious Base64 blobs for hidden injections
    for match in BASE64_CANDIDATE_RE.finditer(content):
        candidate = match.group(0)
        try:
            decoded_bytes = base64.b64decode(candidate, validate=True)
            decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
            if len(decoded_text) >= 12 and decoded_text.isprintable():
                decoded_findings = _scan_raw(
                    decoded_text,
                    source_name=f"{source_name}@line{_line_of_offset(content, match.start())}",
                    is_decoded=True,
                )
                findings.extend(decoded_findings)
        except Exception:
            continue

    return findings
