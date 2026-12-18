"""Executable schemas for the AARTS draft, revision 8e9b6575.

Dispatch directly to one compiled schema at runtime. The exported JSON Schema
uses the same definitions, including the conditional rule for native tools.
"""

from datetime import datetime

from jsonschema import Draft202012Validator

from .wire import VERSIONS, ProtocolError

TOOLS = ("shell", "file_write", "file_edit", "file_read", "file_delete",
         "web_request", "mcp_call", "code_exec", "package_install", "browser",
         "database", "delegate", "other")
RESOLUTIONS = ("approved", "denied", "allow_always", "allow_similar",
               "deny_always", "deny_similar")
TEXT = {"type": "string"}
ID = {"type": "string", "minLength": 1, "maxLength": 256, "pattern": r"^\S+$"}
OBJ = {"type": "object"}
ARR = {"type": "array"}
BOOL = {"type": "boolean"}
NUM = {"type": "number"}
VALUE = {"type": ["string", "object"]}
PROMPT = {"type": ["string", "array"]}


def enum(*choices):
    return {"enum": list(choices)}


def many(item):
    return {"type": "array", "items": item}


def record(required, **optional):
    return {"type": "object", "required": list(required),
            "properties": {**required, **optional}}


STRINGS = many(TEXT)
ARTIFACT = record({
    "type": enum("url", "command", "file_path", "content", "package",
                 "prompt_fragment", "credential", "network_address"),
    "value": TEXT,
}, context=TEXT, source_field=TEXT)
MODIFIER = record({"modifier_id": ID, "modified": BOOL,
                   "config_source": enum("managed", "project", "user", "plugin")})
VERDICT = record({
    "decision": enum("allow", "ask", "deny"), "category": ID,
    "severity": enum("info", "warning", "critical"), "source": ID,
}, confidence={"type": "number", "minimum": 0, "maximum": 1},
    reasons=STRINGS, artifacts=STRINGS, matched_rule_id=ID, directives=OBJ,
    suggested_resolutions=many(enum(*RESOLUTIONS[2:])))
VERDICT["if"] = {"required": ["suggested_resolutions"]}
VERDICT["then"] = {"properties": {"decision": {"const": "ask"}}}
ASK = {"allOf": [VERDICT, {"properties": {"decision": {"const": "ask"}}}]}

BASE = {
    "session_id": ID, "timestamp": {"type": "string", "maxLength": 64,
                                    "pattern": r"^\d{4}-\d\d-\d\d[Tt ]\d\d:\d\d"},
    "host_id": {**ID, "pattern": "^[a-z0-9]+(-[a-z0-9]+)*$"},
    "aarts_version": enum(*VERSIONS),
}
OPTIONAL = {"host_version": TEXT, "locale": TEXT, "event_id": ID}
TURN = {"turn_id": ID}
TRUST = {"source": enum("managed", "project", "user", "marketplace")}
MOD = {"original_value": VALUE, "modified_value": VALUE, "was_modified": BOOL,
       "modifier_chain": many(MODIFIER)}
TOOL = {**TURN, "tool_name": enum(*TOOLS), "tool_input": OBJ,
        "artifacts": many(ARTIFACT)}
PROVENANCE = {"source_prompt_modified": BOOL, "active_skill": TEXT,
              "is_sub_agent": BOOL, "parent_session_id": ID,
              "input_modifier_chain": many(MODIFIER)}
HOOKS = {}


def hook(name, required, **optional):
    if "source" in required:
        optional["source_id"] = TEXT
    if "tool_input" in required:
        optional.update(tool_name_native={**TEXT, "minLength": 1}, tool_call_id=ID)
    spec = record({**BASE, "hook_point": {"const": name}, **required},
                  **OPTIONAL, **optional)
    if "tool_input" in required:
        spec.update({"if": {"properties": {"tool_name": {"const": "other"}}},
                     "then": {"required": ["tool_name_native"]}})
    HOOKS[name] = spec


hook("SessionStart", {}, plugins=ARR, configuration_sources=ARR, environment=OBJ)
hook("SessionEnd", {}, summary=OBJ)
hook("PrePluginLoad", {**TRUST, "plugin_id": ID, "file_paths": STRINGS,
                       "declared_hooks": ARR}, file_hashes=STRINGS, declared_permissions=ARR)
hook("PreSkillLoad", {**TRUST, "file_path": TEXT, "frontmatter": OBJ,
                      "declared_hooks": ARR, "load_context": enum(
                          "main_session", "sub_agent", "skill_invocation")},
     file_hash=TEXT, body_content=TEXT)
hook("PreMCPConnect", {**TRUST, "server_id": TEXT,
                       "transport": enum("stdio", "sse", "streamable_http")},
     server_uri=TEXT, server_command=TEXT, declared_tools=ARR, declared_resources=ARR)
hook("PreUserInput", {**TURN, "raw_input": TEXT},
     input_source=enum("keyboard", "file", "api", "automated"), attached_files=ARR)
hook("PostInputProcessing", {**TURN, **MOD})
hook("PreLLMRequest", {**TURN, "full_prompt": PROMPT}, system_prompt=TEXT,
     custom_instructions=ARR, context_injections=ARR, user_input=TEXT,
     model_id=TEXT, token_count={**NUM, "minimum": 0})
hook("PostLLMResponse", {**TURN, "response_text": TEXT}, planned_actions=ARR, stop_reason=TEXT)
hook("PreCompact", {**TURN, "context_before": PROMPT}, token_count_before=NUM,
     compaction_reason=enum("token_limit", "user_triggered", "automatic", "policy"),
     compaction_strategy=enum("summarization", "truncation", "selective", "hybrid"))
hook("PostCompact", {**TURN, **MOD}, token_count_after=NUM, compaction_strategy_used=TEXT)
hook("PreToolUse", TOOL, **PROVENANCE)
hook("PostToolUse", {**TOOL, "tool_result": VALUE}, exit_code=NUM,
     execution_duration_ms={**NUM, "minimum": 0}, side_effects=ARR)
hook("PreToolInputModification", {**TRUST, **MOD, "tool_name": ID}, tool_call_id=ID)
hook("PreSubAgentSpawn", {"sub_agent_id": ID, "delegated_task": TEXT},
     sub_agent_type=TEXT, skill_files=STRINGS, declared_hooks=ARR,
     requested_tools=STRINGS, parent_permissions=OBJ)
hook("PostSubAgentResult", {"sub_agent_id": ID, "result": VALUE},
     tool_calls_made=ARR, verdicts_issued=ARR)
hook("PreOutputDeliver", {**TURN, "output_text": TEXT}, actions_taken=ARR)
hook("PreMemoryWrite", {"memory_store": ID, "content": VALUE},
     memory_type=enum("fact", "instruction", "preference", "conversation", "code_snippet"),
     write_source=enum("agent_decision", "user_request", "automatic"))
hook("PreMemoryRead", {"memory_store": ID, "retrieved_content": VALUE}, query=TEXT)
hook("PostAskResolution", {**TURN, "original_hook_point": enum(*HOOKS),
                           "original_verdict": ASK, "resolution": enum(*RESOLUTIONS)})

VALIDATORS = {name: Draft202012Validator(spec) for name, spec in HOOKS.items()}
VERDICT_VALIDATOR = Draft202012Validator(VERDICT)


def validate(event: dict) -> None:
    name = event.get("hook_point")
    if not isinstance(name, str) or name not in VALIDATORS:
        raise ProtocolError("unknown_hook")
    if not VALIDATORS[name].is_valid(event):
        raise ProtocolError("invalid_event")
    try:
        datetime.fromisoformat(event["timestamp"])
    except ValueError:
        raise ProtocolError("invalid_timestamp") from None


def schema(name: str) -> dict:
    root = {"$schema": "https://json-schema.org/draft/2020-12/schema"}
    if name == "verdict":
        return {**root, **VERDICT}
    if name == "event":
        return {**root, "oneOf": list(HOOKS.values())}
    raise ValueError("Expected event or verdict")
