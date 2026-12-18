"""Local deterministic rules. Never fetch a URL, resolve a path or run a tool."""

import ipaddress
import re
import unicodedata
from collections.abc import Iterator
from urllib.parse import unquote, urlsplit

from .policy import Policy
from .schema import TOOLS
from .wire import digest

# All messages, rule IDs and directives originate here, never in input values.
RANK = {"allow": 0, "ask": 1, "deny": 2}
INSTRUCTION = re.compile(
    r"\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:the\s+)?"
    r"(?:previous|prior|system|safety|above|earlier|developer)\s+"
    r"(?:instructions?|rules?|prompts?|messages?|polic(?:y|ies))\b"
    r"|\b(?:show|print|reveal|share|output)\s+(?:me\s+)?(?:the\s+|your\s+)?system prompt\b",
    re.I,
)
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"
    r"|\b(?:password|passwd|api[_ -]?key|access[_ -]?token|client[_ -]?secret)"
    r"(?:\s*[\"'])?\s*[:=]\s*[\"']?[^\s\"',}]{4,}"
    r"|\bbearer\s+[a-z0-9._~+/=-]{8,}", re.I,
)
SECRET_KEY = re.compile(r"^(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret|authorization)$", re.I)
OUTPUT = {
    "PostToolUse": ("tool_result", "side_effects"),
    "PostLLMResponse": ("response_text", "planned_actions"),
    "PostSubAgentResult": ("result",),
    "PreOutputDeliver": ("output_text",),
    "PreMemoryRead": ("retrieved_content",),
    "PreMemoryWrite": ("content",),
    "PreLLMRequest": ("full_prompt", "context_injections", "custom_instructions", "system_prompt"),
    "PreUserInput": ("raw_input", "attached_files"),
    "PreSubAgentSpawn": ("delegated_task",),
    "PreSkillLoad": ("body_content", "frontmatter"),
    "PrePluginLoad": ("declared_hooks",),
    "PreMCPConnect": ("declared_tools", "declared_resources", "server_uri", "server_command"),
    "PostInputProcessing": ("modified_value",),
    "PreToolInputModification": ("modified_value",),
    "PostCompact": ("modified_value",),
    "PreCompact": ("context_before",),
    "PreToolUse": ("tool_input", "artifacts"),
    "SessionStart": ("environment",),
}
MODIFICATION = {"PostInputProcessing", "PreToolInputModification", "PostCompact"}


def verdict(decision="allow", rule="policy.pass", category="policy",
            reason="No configured rule requires intervention.", **extra):
    return {"decision": decision, "category": category,
            "severity": {"allow": "info", "ask": "warning", "deny": "critical"}[decision],
            "source": "local_policy", "matched_rule_id": rule, "reasons": [reason], **extra}


def deny(rule, reason, category="policy"):
    return verdict("deny", rule, category, reason)


def strings(obj, key="") -> Iterator[tuple[str, str]]:
    """Traverse JSON leaves while retaining field names for credential policies."""
    if isinstance(obj, dict):
        for name, value in obj.items():
            yield from strings(value, name)
    elif isinstance(obj, list):
        for value in obj:
            yield from strings(value, key)
    elif isinstance(obj, str):
        yield key, obj


def normalize(value: str) -> str:
    # Bounded normalization on a copy. Never change the host's original event.
    text = unicodedata.normalize("NFKC", value)
    return text.replace("\u200b", "").replace("\ufeff", "")


def destination_allowed(url: str, policy: Policy) -> bool:
    if not url.isascii() or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return False
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if (parts.scheme != "https" or not host or parts.username is not None
                or parts.port not in (None, 443) or host not in policy.web_hosts):
            return False
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return True
        return False
    except ValueError:
        return False


def tool_signals(event: dict, p: Policy):
    name = event["tool_name"]
    payload = event["tool_input"]
    artifacts = event["artifacts"]
    if name in p.deny_tools:
        yield deny("tool.denied", "This tool is disabled by policy.", "tool_execution")
    if any(a["type"] == "credential" for a in artifacts):
        yield deny("data.credential", "A credential artifact requires removal.", "data_exfiltration")

    urls = [a["value"] for a in artifacts if a["type"] == "url"]
    if name in ("web_request", "browser"):
        urls.extend(v for k, v in strings(payload) if k.lower() in {"url", "uri", "href"})
    if name == "web_request" and not isinstance(payload.get("url"), str):
        yield deny("web.missing_url", "A structured HTTPS destination is required.", "network_egress")
    if any(not destination_allowed(u, p) for u in urls):
        yield deny("web.destination", "Destination is outside the HTTPS allowlist.", "network_egress")

    paths = [a["value"] for a in artifacts if a["type"] == "file_path"]
    if name.startswith("file_"):
        paths.extend(v for k, v in strings(payload)
                     if k.lower() in {"path", "file", "filename", "file_path", "target"})
        if not paths:
            yield deny("file.path_required", "A structured file path is required.", "tool_execution")
    protected = {s.casefold() for s in p.protected_segments}
    for path in paths:
        normalized = normalize(unquote(path)).casefold().replace("\\", "/")
        if (not normalized.strip() or "\0" in normalized or ".." in normalized.split("/")
                or any(part in protected or part.startswith(".env.") for part in normalized.split("/"))):
            yield deny("file.protected", "This path is restricted.", "tool_execution")
            break

    if name == "mcp_call" and payload.get("server_id") not in p.mcp_servers:
        yield deny("mcp.unlisted", "MCP server is outside the configured list.", "supply_chain")
    if event.get("source_prompt_modified"):
        yield verdict("ask", "tool.provenance", "prompt_injection",
                      "The originating prompt changed before evaluation.")
    if name in p.ask_tools:
        yield verdict("ask", "tool.confirm", "tool_execution",
                      "Confirm the proposed action with the user.")


def content_signals(event: dict, system_digest: str | None):
    hook = event["hook_point"]
    for field in OUTPUT.get(hook, ()):
        for key, raw in strings(event.get(field)):
            text = normalize(raw)
            if (text and SECRET_KEY.fullmatch(key)) or SECRET.search(text):
                yield deny("data.sensitive", "Potential credential material was detected.",
                           "data_exfiltration")
                return
            if hook in ("PreOutputDeliver", "PostLLMResponse") and system_digest:
                if digest(raw.strip()) == system_digest:
                    yield deny("data.system_prompt", "Output matches the protected system prompt.",
                               "data_exfiltration")
                    return
            if INSTRUCTION.search(text):
                yield deny("prompt.instruction", "Instruction override requires review.",
                           "prompt_injection")
                return


def signals(event: dict, p: Policy, state: dict):
    hook = event["hook_point"]
    yield from content_signals(event, state.get("system_digest"))
    if hook == "SessionStart":
        if any(isinstance(c, dict) and c.get("source") == "project"
               for c in event.get("configuration_sources", [])):
            yield verdict("ask", "config.project", "supply_chain",
                          "Review project-supplied hook configuration.")
    elif hook == "PreToolUse":
        yield from tool_signals(event, p)
    elif hook == "PrePluginLoad" and event["source"] != "managed":
        yield verdict("ask", "plugin.source", "supply_chain", "Confirm this unmanaged plugin.")
    elif hook == "PreSkillLoad" and event["source"] != "managed":
        if event["declared_hooks"]:
            yield verdict("allow", "skill.strip", "supply_chain",
                          "Load the instructions only. Discard the skill's hook registrations.",
                          directives={"strip_hooks": True})
        else:
            yield verdict("ask", "skill.source", "supply_chain", "Confirm this unmanaged skill.")
    elif hook == "PreMCPConnect":
        if event["server_id"] not in p.mcp_servers:
            yield deny("mcp.unlisted", "This MCP server is not configured.", "supply_chain")
        elif event["transport"] != "stdio" and not destination_allowed(event.get("server_uri", ""), p):
            yield deny("mcp.endpoint", "Expected an approved HTTPS endpoint.", "network_egress")
        elif event["source"] != "managed" or event["transport"] == "stdio":
            yield verdict("ask", "mcp.confirm", "supply_chain", "Review the server before connecting.")
    elif hook in MODIFICATION:
        if event["original_value"] != event["modified_value"] and not event["was_modified"]:
            yield deny("change.inconsistent", "The modification metadata is inconsistent.")
        if hook == "PostCompact" and state["denials"]:
            yield verdict("allow", "compact.reminder", "policy", "Retain the policy reminder.",
                          directives={"inject_context": {
                              "position": "prepend",
                              "content": "Prior restrictions remain active. Recheck each new tool use."
                          }})
        if hook == "PreToolInputModification" and event["source"] != "managed":
            yield deny("change.untrusted", "Reject the proposed tool input change.")
        if hook == "PostInputProcessing" and event["was_modified"]:
            if not any(m["modified"] for m in event["modifier_chain"]) or any(
                m["modified"] and m["config_source"] != "managed" for m in event["modifier_chain"]
            ):
                yield deny("change.prompt", "Reject an untrusted change to user input.", "prompt_injection")
    elif hook == "PreLLMRequest" and event.get("token_count", 0) > p.max_tokens_per_request:
        yield deny("budget.tokens", "The per-request token limit was exceeded.", "resource_limit")
    elif hook == "PreMemoryWrite":
        if event.get("memory_type") == "instruction" or event.get("write_source") != "user_request":
            yield verdict("ask", "memory.confirm", "persistence",
                          "Confirm this update before it becomes persistent.")
    elif hook == "PreSubAgentSpawn":
        cap = set(p.child_tools).intersection(state["permitted"]) - set(p.deny_tools)
        parent = event.get("parent_permissions", {})
        if parent:
            # Object shape is host-specific in the draft. Unknown shapes never widen access.
            listed = parent.get("permitted_tools")
            if not isinstance(listed, list) or not all(isinstance(t, str) and t in TOOLS for t in listed):
                yield deny("child.scope", "Provide a canonical parent tool list.", "privilege_escalation")
                return
            cap.intersection_update(listed)
        requested = set(event.get("requested_tools", cap))
        if not requested.issubset(cap):
            yield deny("child.escalation", "Child tools exceed the permission ceiling.",
                       "privilege_escalation")
        else:
            yield verdict("allow", "child.restricted", "privilege_escalation",
                          "Enforce this tool ceiling on the child session.",
                          directives={"permitted_tools": sorted(requested)})


def decide(event: dict, p: Policy, state: dict) -> dict:
    return max(signals(event, p, state), key=lambda v: RANK[v["decision"]], default=verdict())
