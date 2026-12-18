import unittest

from aarts_engine import Engine, Policy
from aarts_engine.schema import VERDICT_VALIDATOR

BASE = dict(session_id="session1", host_id="docs-app",
            timestamp="2026-05-01T11:12:13Z", aarts_version="0.1")
TOOL = dict(turn_id="t", tool_name="file_read", tool_input={"path": "guide.md"}, artifacts=[])
MOD = dict(original_value="old", modified_value="new", was_modified=True,
           modifier_chain=[dict(modifier_id="fmt", config_source="managed", modified=True)])
FIXTURES = {
    "SessionStart": {},
    "PrePluginLoad": dict(source="managed", plugin_id="p", file_paths=[], declared_hooks=[]),
    "PreSkillLoad": dict(source="managed", file_path="skill", frontmatter={},
                         declared_hooks=[], load_context="main_session"),
    "PreMCPConnect": dict(source="managed", server_id="catalog", transport="streamable_http",
                          server_uri="https://docs.example.org/catalog"),
    "PreUserInput": dict(turn_id="t", raw_input="Summarise the purchase order"),
    "PostInputProcessing": dict(turn_id="t", **MOD),
    "PreLLMRequest": dict(turn_id="t", full_prompt=[{"role": "user", "content": "hello"}]),
    "PostLLMResponse": dict(turn_id="t", response_text="Here is your document."),
    "PreToolUse": TOOL,
    "PostToolUse": dict(**TOOL, tool_result="result"),
    "PreToolInputModification": dict(source="managed", tool_name="file_read", **MOD),
    "PreSubAgentSpawn": dict(sub_agent_id="child", delegated_task="Read the guide."),
    "PostSubAgentResult": dict(sub_agent_id="child", result="Overview"),
    "PreOutputDeliver": dict(turn_id="t", output_text="The order is ready."),
    "PreMemoryWrite": dict(memory_store="local", content="tea", write_source="user_request"),
    "PreMemoryRead": dict(memory_store="local", retrieved_content={"preference": "tea"}),
    "PreCompact": dict(turn_id="t", context_before=["a", "b"]),
    "PostCompact": dict(turn_id="t", **MOD),
    "PostAskResolution": dict(turn_id="t", original_hook_point="PreToolUse", resolution="approved",
                              original_verdict={"decision": "ask", "source": "example",
                                                "severity": "warning", "category": "tool"}),
    "SessionEnd": {},
}


def event(hook="PreToolUse", **fields):
    return {**BASE, **FIXTURES[hook], "hook_point": hook, **fields}


def channel(engine, source="local"):
    ch = engine.channel(source)
    assert ch.request({"aarts_version": "0"})["compatible"]
    return ch


class Case(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.engine = Engine(Policy.load("examples/policy.toml"), clock=lambda: self.now)
        self.addCleanup(self.engine.close)
        self.ch = channel(self.engine)
        self.send("SessionStart")

    def send(self, hook="PreToolUse", **fields):
        v = self.ch.request(event(hook, **fields))
        VERDICT_VALIDATOR.validate(v)
        return v

    def expect(self, decision, hook="PreToolUse", **fields):
        v = self.send(hook, **fields)
        self.assertEqual(v["decision"], decision, v)
        return v
