import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from aarts_engine import Engine, ProtocolError
from aarts_engine.cli import stdio
from aarts_engine.schema import HOOKS, TOOLS, schema, validate
from aarts_engine.wire import MAX_BYTES, decode
from tests.support import Case, FIXTURES, event


class Contract(Case):
    def test_twenty_hooks_and_exported_schema(self):
        self.assertEqual(len(HOOKS), 20)
        self.assertEqual(set(HOOKS), set(FIXTURES))
        for kind in ("event", "verdict"):
            Draft202012Validator.check_schema(schema(kind))
        validator = Draft202012Validator(schema("event"))
        for name in HOOKS:
            with self.subTest(hook=name):
                validator.validate(event(name))
                validate(event(name))

    def test_every_hook_in_a_live_session(self):
        for name in FIXTURES:
            if name == "SessionStart":
                continue
            with self.subTest(hook=name):
                if name == "PostAskResolution":
                    ask = self.expect("ask", tool_name="file_write")
                    self.expect("allow", name, original_verdict=ask)
                else:
                    self.expect("allow", name)

    def test_every_required_field(self):
        for name, model in HOOKS.items():
            for field in model["required"]:
                data = event(name)
                del data[field]
                with self.subTest(hook=name, field=field), self.assertRaises(ProtocolError):
                    validate(data)

    def test_tool_categories(self):
        self.assertEqual(len(TOOLS), 13)
        for name in TOOLS:
            with self.subTest(name=name):
                self.send(tool_name=name, tool_name_native="custom")

    def test_invalid_events(self):
        for patch in [
            {"timestamp": "2026-02-30T11:12:00Z"}, {"aarts_version": "1"},
            {"tool_name": "other"}, {"tool_name": "unregistered"},
            {"artifacts": [{"type": "unexpected", "value": "x"}]},
            {"artifacts": [{"type": "url"}]}, {"tool_input": "text"},
            {"hook_point": ["PreToolUse"]}, {"host_id": "Missing Space"},
            {"source_prompt_modified": 1}, {"event_id": ""}, {"tool_call_id": 3},
        ]:
            with self.subTest(patch=patch), self.assertRaises(ProtocolError):
                self.ch.request({**event(), **patch})

    def test_reject_invalid_approval_values(self):
        with self.assertRaises(ProtocolError):
            self.send("PostAskResolution", resolution="yes")
        with self.assertRaises(ProtocolError):
            self.send("PostAskResolution", original_verdict=self.send())

    def test_negotiation_and_reset(self):
        ch = self.engine.channel()
        with self.assertRaisesRegex(ProtocolError, "version_check"):
            ch.request(event())
        self.assertTrue(ch.request({"aarts_version": "0.1"})["compatible"])
        self.assertFalse(ch.request({"aarts_version": "1"})["compatible"])
        with self.assertRaisesRegex(ProtocolError, "version_check"):
            ch.request(event())

    def test_malformed_json(self):
        for raw in (b"[]", b"null", b"\xff", b"{", b'{"a":1,"a":2}', b'{"x":NaN}',
                    b'{"x":1e999}', b'{"x":"\\ud800"}', b"x" * (MAX_BYTES + 1),
                    b'{"x":' + b"["*50 + b"]"*50 + b"}"):
            with self.assertRaises(ProtocolError):
                decode(raw)

    def test_resynchronizes_after_large_frame(self):
        data = io.BytesIO(b"x" * (MAX_BYTES * 2) + b'\n{"aarts_version":"0"}\n')
        out = io.BytesIO()
        stdio(self.engine.channel(), data, out)
        messages = [decode(line) for line in out.getvalue().splitlines()]
        self.assertEqual(messages[0], {"error": "frame_too_large"})
        self.assertTrue(messages[1]["compatible"])
        self.assertEqual(len(messages), 2)

    def test_real_subprocess(self):
        payload = Path("examples/quickstart.jsonl").read_bytes()
        proc = subprocess.run([sys.executable, "-m", "aarts_engine", "stdio"],
                              input=payload, capture_output=True, check=True, timeout=15)
        self.assertFalse(proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertTrue(responses[0]["compatible"])
        self.assertEqual([v["decision"] for v in responses[1:]],
                         ["allow", "allow", "allow", "ask", "deny", "allow"])


if __name__ == "__main__":
    unittest.main()
