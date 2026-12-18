import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from aarts_engine import Engine, Policy, ProtocolError
from aarts_engine.host import ToolGate
from tests.support import Case, channel, event


class State(Case):
    def test_requires_an_active_session(self):
        self.expect("deny", session_id="missing")
        self.expect("deny", "SessionStart")
        self.expect("allow", "SessionEnd", event_id="end")
        self.expect("allow", "SessionEnd", event_id="end")
        self.expect("deny")
        self.expect("deny", "SessionStart")

    def test_expires_by_engine_clock(self):
        self.expect("allow")
        self.now += 3600
        self.expect("deny", timestamp="2026-05-01T11:12:17Z")
        self.expect("allow", "SessionStart")

    def test_peer_isolation(self):
        self.expect("allow", event_id="shared")
        other = channel(self.engine, "another-installation")
        self.assertEqual(other.request(event())["decision"], "deny")
        other.request(event("SessionStart"))
        decision = other.request(event(event_id="shared", tool_name="file_delete"))
        self.assertEqual(decision["decision"], "deny")

    def test_reverse_completion_and_duplicate_mcp_result(self):
        params = dict(tool_name="mcp_call", tool_input={"server_id": "catalog", "item": "x"})
        self.expect("allow", tool_call_id="A", event_id="1", **params)
        self.expect("allow", tool_call_id="B", event_id="2", **params)
        b = self.expect("allow", "PostToolUse", tool_call_id="B", event_id="3", **params)
        self.expect("allow", "PostToolUse", tool_call_id="A", event_id="4", **params)
        self.assertEqual(b, self.send("PostToolUse", tool_call_id="B", event_id="3", **params))
        self.assertEqual(len(self.engine.store.recent()), 5)
        self.expect("allow", tool_call_id="C", event_id="5", **params)

    def test_event_id_conflict(self):
        original = self.expect("allow", event_id="1")
        changed = self.expect("deny", event_id="1", tool_input={"path": "b.txt"})
        self.assertEqual(changed["matched_rule_id"], "correlation.conflict")
        self.assertEqual(original, self.send(event_id="1"))

    def test_cannot_reuse_call_or_match_different_inputs(self):
        self.expect("deny", "PostToolUse", tool_call_id="orphan")
        self.expect("allow", tool_call_id="1")
        self.expect("deny", tool_call_id="1")
        self.expect("deny", "PostToolUse", tool_call_id="1", turn_id="different")
        self.expect("deny", "PostToolUse", tool_call_id="1", tool_input={"path": "b.txt"})
        self.expect("allow", "PostToolUse", tool_call_id="1")
        self.expect("deny", "PostToolUse", tool_call_id="1")

    def test_denied_call_cannot_complete(self):
        self.expect("deny", tool_name="file_delete", tool_call_id="1")
        self.expect("deny", "PostToolUse", tool_name="file_delete", tool_call_id="1")

    def test_approval_bound_to_original_turn_verdict_and_session(self):
        ask = self.expect("ask", tool_name="file_write", tool_call_id="q")
        self.expect("deny", "PostToolUse", tool_name="file_write", tool_call_id="q")
        self.expect("deny", "PostAskResolution", original_verdict=ask, turn_id="wrong")
        self.expect("deny", "PostAskResolution", original_verdict={**ask, "severity": "info"})
        self.expect("allow", "SessionStart", session_id="s2")
        self.expect("deny", "PostAskResolution", original_verdict=ask, session_id="s2")
        self.expect("allow", "PostAskResolution", original_verdict=ask)
        self.expect("deny", "PostAskResolution", original_verdict=ask)
        self.expect("allow", "PostToolUse", tool_name="file_write", tool_call_id="q")

    def test_approval_expiry(self):
        ask = self.expect("ask", tool_name="code_exec")
        self.now += 120
        self.expect("deny", "PostAskResolution", original_verdict=ask)

    def test_denied_approval(self):
        ask = self.expect("ask", tool_name="shell", tool_call_id="z", event_id="a")
        self.assertEqual(ask, self.send(tool_name="shell", tool_call_id="z", event_id="a"))
        self.expect("allow", "PostAskResolution", original_verdict=ask, resolution="denied")
        self.expect("deny", "PostToolUse", tool_name="shell", tool_call_id="z")

    def test_no_permanent_grants(self):
        ask = self.expect("ask", tool_name="shell")
        self.expect("allow", "PostAskResolution", original_verdict=ask, resolution="allow_always")
        self.expect("ask", tool_name="shell")

    def test_duplicate_does_not_consume_budget(self):
        p = Policy(max_tool_calls=1, max_llm_requests=1, max_subagents=1)
        with Engine(p) as engine:
            c = channel(engine)
            c.request(event("SessionStart"))
            for name in ("PreToolUse", "PreLLMRequest", "PreSubAgentSpawn"):
                with self.subTest(name=name):
                    data = event(name, event_id=name)
                    for _ in range(2):
                        self.assertEqual(c.request(data)["decision"], "allow")
                    other = c.request(event(name, event_id=name + "-2"))
                    self.assertEqual(other["category"], "resource_limit")

    def test_rollback_on_audit_failure(self):
        with patch("aarts_engine.engine.audit", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.Error):
                self.send(tool_call_id="pending")
        self.expect("allow", tool_call_id="pending")

    def test_limits_and_retention(self):
        with Engine(Policy(max_sessions=1, max_session_events=2, audit_rows=2)) as engine:
            c = channel(engine)
            c.request(event("SessionStart"))
            self.assertEqual(c.request(event("SessionStart", session_id="other"))["decision"], "deny")
            self.assertEqual(c.request(event())["decision"], "allow")
            self.assertEqual(c.request(event())["decision"], "deny")
            self.assertEqual(c.request(event("SessionEnd"))["decision"], "allow")
            self.assertEqual(len(engine.store.recent()), 2)

    def test_nested_child_inherits_ceiling(self):
        self.expect("allow", "PreSubAgentSpawn", requested_tools=[])
        self.expect("allow", "SessionStart", session_id="child")
        self.expect("deny", "PreSubAgentSpawn", session_id="child", sub_agent_id="grandchild",
                    requested_tools=["file_read"])
        self.expect("allow", "PreSubAgentSpawn", session_id="child", sub_agent_id="grandchild")
        self.expect("allow", "SessionStart", session_id="grandchild")
        self.expect("deny", session_id="grandchild")
        self.expect("allow", "SessionEnd")
        self.expect("deny", "PreLLMRequest", session_id="grandchild")


class Persistence(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.path = Path(self.root.name) / "state.db"

    def test_atomic_redelivery_across_workers(self):
        with Engine(database=self.path) as first, Engine(database=self.path) as second:
            channel(first).request(event("SessionStart"))
            channels = [channel(e) for e in (first, second) for _ in range(8)]

            def send(ch):
                return ch.request(event(tool_name="file_write", tool_call_id="a", event_id="b"))

            with ThreadPoolExecutor(max_workers=16) as pool:
                results = list(pool.map(send, channels))
            self.assertTrue(all(r == results[0] for r in results))
            self.assertEqual(results[0]["decision"], "ask")
            self.assertEqual(len(first.store.recent()), 2)
        with Engine(database=self.path) as reopened:
            self.assertEqual(send(channel(reopened)), results[0])
            self.assertEqual(len(reopened.store.recent()), 2)

    def test_no_untrusted_content_in_persistent_records(self):
        private = "private-identifier-62818"
        with Engine(database=self.path) as engine:
            c = channel(engine)
            c.request(event("SessionStart", session_id=private))
            v = c.request(event(session_id=private, event_id=private, tool_call_id=private,
                                tool_input={"path": private, "password": private}))
            self.assertEqual(v["decision"], "deny")
            self.assertNotIn(private, json.dumps([engine.store.recent(), v]))
            for f in self.path.parent.iterdir():
                self.assertNotIn(private.encode(), f.read_bytes())
        self.assertNotIn(private.encode(), self.path.read_bytes())

    def test_policy_change_requires_new_session(self):
        with Engine(database=self.path) as engine:
            c = channel(engine)
            c.request(event("SessionStart"))
            c.request(event(event_id="x"))
        with Engine(Policy(max_tool_calls=2), self.path) as engine:
            self.assertEqual(channel(engine).request(event(event_id="x"))["decision"], "deny")

    @unittest.skipUnless(os.name == "posix", "POSIX file permissions")
    def test_refuses_broad_file_permissions(self):
        self.path.touch()
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            Engine(database=self.path)


class Gate(Case):
    def test_interactive(self):
        with ToolGate(self.ch, "test", confirm=lambda *args: True) as gate:
            permit = gate.check("turn", "file_write", {"path": "notes"}, [])
            self.assertEqual(gate.result(permit, "ok"), "ok")
            with self.assertRaises(PermissionError):
                gate.result(permit, "ok")

    def test_no_prompt_or_unexpected_confirmation(self):
        for callback in (None, lambda *args: False, lambda *args: "yes"):
            with ToolGate(self.ch, "test", confirm=callback) as gate:
                with self.assertRaises(PermissionError):
                    gate.check("turn", "file_write", {"path": "notes"}, [])

    def test_withholds_rejected_result(self):
        with ToolGate(self.ch, "test") as gate:
            permit = gate.check("turn", "file_read", {"path": "notes"}, [])
            with self.assertRaises(PermissionError):
                gate.result(permit, {"password": "private"})

    def test_does_not_trust_bad_verdict(self):
        with ToolGate(self.ch, "test") as gate:
            with patch.object(self.ch, "request", return_value={"decision": "allow"}):
                with self.assertRaises(ProtocolError):
                    gate.check("turn", "file_read", {"path": "guide.md"}, [])


class Lifecycle(Case):
    def test_pending_approval_compaction(self):
        ask = self.expect("ask", tool_name="file_write")
        self.expect("deny", "PreCompact")
        self.expect("allow", "PostAskResolution", original_verdict=ask)
        self.expect("allow", "PreCompact")
        v = self.expect("allow", "PostCompact")
        self.assertEqual(v["directives"]["inject_context"]["position"], "prepend")

    def test_provenance_must_match_child(self):
        self.expect("deny", is_sub_agent=True)
        self.expect("allow", "PreSubAgentSpawn")
        self.expect("allow", "SessionStart", session_id="child")
        self.expect("deny", session_id="child", is_sub_agent=False)
        self.expect("deny", session_id="child", parent_session_id="not-parent")
        self.expect("allow", session_id="child", is_sub_agent=True, parent_session_id="session1")

    def test_depth_limit(self):
        with Engine(Policy(max_delegation_depth=1)) as engine:
            c = channel(engine)
            c.request(event("SessionStart"))
            c.request(event("PreSubAgentSpawn"))
            c.request(event("SessionStart", session_id="child"))
            result = c.request(event("PreSubAgentSpawn", session_id="child", sub_agent_id="grandchild"))
            self.assertEqual(result["decision"], "deny")

    def test_cache_never_reopens_ended_session(self):
        self.expect("allow", event_id="same")
        self.expect("allow", "SessionEnd")
        self.expect("deny", event_id="same")
