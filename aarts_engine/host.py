"""A small host-side example for tool calls. The engine never executes tools."""

import secrets
from copy import deepcopy
from datetime import datetime, timezone

from .schema import VERDICT_VALIDATOR
from .wire import ProtocolError


def timestamp():
    return datetime.now(timezone.utc).isoformat()


class ToolGate:
    """Deny by default on errors. Caller decides how to present and execute actions.

    A successful check is for this one attempt. The trusted application must
    execute exactly the evaluated action at most once and keep IDs out of model control.
    """

    def __init__(self, channel, host_id, *, confirm=None):
        self.channel = channel
        self.confirm = confirm
        self.base = {"aarts_version": "0.1", "host_id": host_id,
                     "session_id": secrets.token_hex(16)}
        self._open = False

    def _event(self, hook, **fields):
        return {**self.base, "event_id": secrets.token_hex(16),
                "timestamp": timestamp(), "hook_point": hook, **fields}

    def _request(self, event):
        result = self.channel.request(event)
        if not VERDICT_VALIDATOR.is_valid(result):
            raise ProtocolError("invalid_verdict")
        return result

    def __enter__(self):
        if self.channel.request({"aarts_version": "0"}).get("compatible") is not True:
            raise ProtocolError("incompatible_engine")
        if self._request(self._event("SessionStart"))["decision"] != "allow":
            raise PermissionError("Session was not allowed")
        self._open = True
        return self

    def __exit__(self, exc_type, *args):
        self._open = False
        try:
            self._request(self._event("SessionEnd"))
        except Exception:
            if exc_type is None:
                raise

    def check(self, turn, tool, payload, artifacts, *, native=None):
        if not self._open:
            raise RuntimeError("Use the gate as a context manager")
        fields = deepcopy({"turn_id": turn, "tool_name": tool, "tool_input": payload,
                           "artifacts": artifacts, "tool_call_id": secrets.token_hex(16)})
        if native is not None:
            fields["tool_name_native"] = native
        event = self._event("PreToolUse", **fields)
        decision = self._request(event)
        if decision["decision"] == "allow":
            return fields
        if decision["decision"] == "ask" and self.confirm:
            approved = self.confirm(deepcopy(event), deepcopy(decision)) is True
            feedback = self._event("PostAskResolution", turn_id=turn, original_hook_point="PreToolUse",
                                   original_verdict=decision, resolution="approved" if approved else "denied")
            ack = self._request(feedback)
            if approved and ack["decision"] == "allow":
                return fields
        raise PermissionError("Tool invocation withheld")

    def result(self, checked, result):
        if not self._open:
            raise RuntimeError("Session is closed")
        snapshot = deepcopy(result)
        decision = self._request(self._event("PostToolUse", **checked, tool_result=snapshot))
        if decision["decision"] != "allow":
            raise PermissionError("Tool result withheld")
        return snapshot
