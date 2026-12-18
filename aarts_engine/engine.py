"""Versioned channels and atomic session, approval and tool-call state transitions."""

import json
import secrets
import time
from dataclasses import dataclass
from threading import RLock

from .policy import Policy
from .rules import decide, deny, verdict
from .schema import TOOLS, validate
from .store import Store, audit, identifier, replay, save
from .wire import ENGINE_VERSION, ProtocolError, decode, digest, encode, negotiate


def _state(permitted=TOOLS, parent=None, depth=0):
    return {"events": 0, "tools": 0, "requests": 0, "children": 0,
            "parent": parent, "depth": depth, "denials": 0,
            "permitted": list(permitted), "system_digest": None}


def _scope(source, host, session):
    return digest([source, host, session])


def _call_binding(event):
    native = event["tool_name_native"] if event["tool_name"] == "other" else None
    return digest([event["turn_id"], event["tool_name"], native, event["tool_input"]])


def _conflict():
    return deny("correlation.conflict", "The supplied identifier has a conflicting binding.",
                "correlation")


@dataclass
class Session:
    key: str
    status: str
    state: dict
    expires: int

    def persist(self, db):
        db.execute("UPDATE sessions SET status=?, state=? WHERE scope=?",
                   (self.status, encode(self.state), self.key))


class Engine:
    """One process can serve several mutually isolated, trusted host identities."""

    def __init__(self, policy=None, database=":memory:", *, clock=time.time):
        self.policy = policy or Policy()
        self.fingerprint = digest([ENGINE_VERSION, self.policy.fingerprint])
        self.store = Store(database)
        self.clock = clock

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self.store.close()

    def channel(self, source="local"):
        if not isinstance(source, str) or not source:
            raise ValueError("A trusted source is required")
        return Channel(self, source)

    def _evaluate(self, source, event):
        validate(event)
        p = self.policy
        scope = _scope(source, event["host_id"], event["session_id"])
        key = identifier(event, "event_id")
        fingerprint = digest(event) if key else None
        hook = event["hook_point"]
        with self.store.transaction() as db:
            now = int(self.clock())

            def reject(response):
                audit(db, scope, event, response, now, p)
                return response

            db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
            row = db.execute("SELECT * FROM sessions WHERE scope=?", (scope,)).fetchone()
            if row is None:
                if hook != "SessionStart":
                    return reject(deny("session.missing", "Begin a new session before sending events."))
                if db.execute("SELECT count(*) FROM sessions").fetchone()[0] >= p.max_sessions:
                    return reject(deny("budget.sessions", "The session capacity has been reached."))
                s = Session(scope, "reserved", _state(), now + p.session_seconds)
                db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,NULL)",
                           (scope, s.expires, self.fingerprint, s.status, encode(s.state)))
            else:
                if row["policy"] != self.fingerprint:
                    return reject(deny("session.policy", "Start a new session under the active policy."))
                s = Session(scope, row["status"], json.loads(row["state"]), row["expires"])

            if s.status == "ended" and hook != "SessionEnd":
                return reject(deny("session.ended", "The session is closed."))
            if key:
                cached = replay(db, scope, key, fingerprint)
                if cached is False:
                    return reject(_conflict())
                if cached is not None:
                    return cached

            if s.status == "ended" or (hook == "SessionStart" and s.status != "reserved"):
                return reject(deny("session.reused", "Session identifiers cannot be reused."))
            if hook not in ("SessionStart", "SessionEnd", "PostAskResolution") and s.status != "active":
                return reject(deny("session.inactive", "The session is not active."))
            if s.state["events"] >= p.max_session_events and hook != "SessionEnd":
                return reject(deny("budget.events", "Start a new session. Event budget exhausted."))
            s.state["events"] += 1
            if hook == "SessionEnd":
                self._end(db, s)
                response = verdict()
            elif hook == "PostAskResolution":
                response = self._resolve(db, s, event, now)
            else:
                response = self._transition(db, s, event, now, source)
                if hook == "SessionStart":
                    s.status = {"allow": "active", "ask": "pending", "deny": "ended"}[response["decision"]]
                if response["decision"] == "ask":
                    self._remember_ask(db, s, event, response, now)

            if response["decision"] == "deny":
                s.state["denials"] += 1
            s.persist(db)
            save(db, scope, key, fingerprint, response)
            audit(db, scope, event, response, now, p, s.state["events"])
            return response

    @staticmethod
    def _end(db, s):
        # Keep tombstones until expiry so closed children cannot be restarted as roots.
        db.execute("""
            WITH RECURSIVE family(scope) AS (
              SELECT ? UNION ALL
              SELECT sessions.scope FROM sessions JOIN family ON sessions.parent=family.scope
            )
            UPDATE sessions SET status='ended' WHERE scope IN family
        """, (s.key,))
        s.status = "ended"

    def _transition(self, db, s, e, now, source):
        hook = e["hook_point"]
        p = self.policy
        st = s.state
        if hook == "PreToolUse":
            if "is_sub_agent" in e and e["is_sub_agent"] != bool(st["parent"]):
                return deny("child.identity", "Child provenance conflicts with the session.")
            if "parent_session_id" in e and digest(e["parent_session_id"]) != st["parent"]:
                return deny("child.parent", "Parent identity conflicts with the session.")
            if e["tool_name"] not in st["permitted"]:
                return deny("child.restricted", "The tool exceeds the inherited scope.", "privilege_escalation")
            if st["tools"] >= p.max_tool_calls:
                return deny("budget.tools", "Session tool budget exhausted.", "resource_limit")
            st["tools"] += 1
        elif hook == "PreLLMRequest":
            if st["requests"] >= p.max_llm_requests:
                return deny("budget.requests", "Session model budget exhausted.", "resource_limit")
            st["requests"] += 1
        elif hook == "PreSubAgentSpawn":
            if st["children"] >= p.max_subagents or st["depth"] >= p.max_delegation_depth:
                return deny("budget.children", "Delegation budget exhausted.", "resource_limit")
        elif hook == "PreCompact":
            pending = db.execute(
                "SELECT 1 FROM approvals WHERE scope=? AND expires>? LIMIT 1",
                (s.key, now),
            ).fetchone()
            if pending:
                return deny("compact.pending", "Resolve pending approvals before compaction.")

        result = decide(e, p, st)
        if hook in ("PreToolUse", "PostToolUse") and "tool_call_id" in e:
            call = identifier(e, "tool_call_id")
            binding = _call_binding(e)
            if hook == "PreToolUse":
                cur = db.execute("INSERT OR IGNORE INTO calls VALUES(?,?,?,?)",
                                 (s.key, call, binding, result["decision"]))
            else:
                cur = db.execute(
                    """UPDATE calls SET status='completed'
                       WHERE scope=? AND id=? AND binding=? AND status='allow'""",
                    (s.key, call, binding),
                )
            if cur.rowcount != 1:
                return _conflict()
        if hook == "PreLLMRequest" and result["decision"] == "allow" and e.get("system_prompt"):
            st["system_digest"] = digest(e["system_prompt"].strip())
        if hook == "PreSubAgentSpawn" and result["decision"] == "allow":
            if db.execute("SELECT count(*) FROM sessions").fetchone()[0] >= p.max_sessions:
                return deny("budget.sessions", "Session capacity reached.", "resource_limit")
            child = _scope(source, e["host_id"], e["sub_agent_id"])
            cap = result["directives"]["permitted_tools"]
            child_state = _state(cap, digest(e["session_id"]), st["depth"] + 1)
            cur = db.execute("INSERT OR IGNORE INTO sessions VALUES(?,?,?,?,?,?)",
                             (child, s.expires, self.fingerprint, "reserved", encode(child_state), s.key))
            if cur.rowcount != 1:
                return _conflict()
            st["children"] += 1
        return result

    def _remember_ask(self, db, s, event, response, now):
        # Bind the complete verdict, hook and turn. PostAskResolution echoes it.
        token = secrets.token_hex(16)
        response["directives"] = {"approval_id": token}
        hook = event["hook_point"]
        call_id = identifier(event, "tool_call_id") if hook == "PreToolUse" else None
        db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?)",
                   (s.key, digest(token), digest(response), identifier(event, "turn_id"),
                    min(now + self.policy.approval_seconds, s.expires), call_id, hook))

    @staticmethod
    def _resolve(db, s, event, now):
        original = event["original_verdict"]
        token = original.get("directives", {}).get("approval_id")
        row = db.execute("SELECT * FROM approvals WHERE scope=? AND id=?",
                         (s.key, digest(token))).fetchone()
        if (row is None or row["expires"] <= now or row["binding"] != digest(original)
                or row["original"] != event["original_hook_point"]
                or (row["turn"] and row["turn"] != identifier(event, "turn_id"))):
            return deny("approval.invalid", "Unmatched, stale or already consumed approval.", "approval")
        db.execute("DELETE FROM approvals WHERE scope=? AND id=?", (s.key, row["id"]))
        approved = event["resolution"] in ("approved", "allow_always", "allow_similar")
        if row["call_id"]:
            db.execute("UPDATE calls SET status=? WHERE scope=? AND id=? AND status='ask'",
                       ("allow" if approved else "deny", s.key, row["call_id"]))
        if row["original"] == "SessionStart":
            s.status = "active" if approved else "ended"
        # A notification acknowledges feedback. It never authorizes a future action.
        return verdict("allow", "approval.accepted" if approved else "approval.rejected",
                       "approval", "The one-time resolution was recorded.")


class Channel:
    """One negotiated conversation. Bind source to the caller, never to JSON."""

    def __init__(self, engine, source):
        self._engine = engine
        self._source = source
        self._ready = False
        self._lock = RLock()

    def request(self, data: dict) -> dict:
        return self.receive(encode(data))

    def receive(self, raw: bytes) -> dict:
        with self._lock:
            message = decode(raw)
            if "hook_point" not in message:
                self._ready = False
                response = negotiate(message)
                self._ready = response["compatible"]
                return response
            if not self._ready:
                raise ProtocolError("version_check_required")
            return self._engine._evaluate(self._source, message)
