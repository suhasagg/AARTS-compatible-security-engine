# AARTS-compatible security engine

A Python policy engine for the [AARTS v0.1 draft](https://github.com/gendigitalinc/aarts/blob/8e9b6575ffd060c39b084003ef11f1cb3336f601/standard.md). It checks proposed agent actions and the content returned to an agent. A trusted host submits events, receives `allow`, `ask` or `deny`, and enforces the result.

The engine handles **20 hook types** and **13 canonical tool categories**. One policy and one transaction model serve all three interfaces. You can embed it, pipe JSON lines to a subprocess, or run a mutually authenticated HTTPS service. Local evaluation works offline.

**Status** · Independent implementation against a pinned draft. No Gen Digital affiliation, upstream certification or third-party security audit. The optional protocol extensions are documented separately.

[Quick start](#quick-start) · [Hook coverage](docs/compatibility.md) · [Deployment](docs/operations.md) · [Policy file](examples/policy.toml) · [Tests](tests)

## Quick start

Use Python 3.11 or later. The steps below work from the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[remote]'
python examples/demo.py
aarts-engine stdio --policy examples/policy.toml < examples/quickstart.jsonl
```

Install with `python -m pip install .` for a local-only setup. The [demo](examples/demo.py) uses an in-memory document dictionary, so no model, files, tokens or paid APIs are required. It reads an approved guide and withholds a request for a protected file.

The [JSONL walkthrough](examples/quickstart.jsonl) emits seven responses. The first confirms version compatibility. The following decisions are `allow` for session start, `allow` for reading the guide, `allow` for its result, `ask` for writing notes, `deny` for reading a protected path and `allow` as the end notification acknowledgement. The example leaves the write unexecuted.

## How it works

```mermaid
flowchart TD
    H["Trusted agent host"] --> C{"Integration"}
    C --> P["Python channel"]
    C --> S["JSON lines"]
    C --> R["HTTPS with mutual TLS"]
    P --> V["Check version and validate event"]
    S --> V
    R --> V
    V --> T{"Session and event identity"}
    T -->|Duplicate| D["Return recorded verdict"]
    T -->|Conflict| B["Deny and record"]
    T -->|New event| E["Evaluate rules and permissions"]
    E --> A["Commit decision, audit and state"]
    D --> F["Host enforces result"]
    B --> F
    A --> F
```

1. The host negotiates the draft version and opens a session. A host owns the event IDs and tool metadata. Model-generated text must never decide the host identity, tool classification, approval or policy.
2. The engine validates the envelope and hook fields. It scopes state to the trusted source, host and session. The remote service obtains the source from the verified client certificate.
3. One SQLite transaction applies policy, updates budgets and records the decision. Repeated delivery of a known event returns the recorded decision. Reusing the same ID for different content yields a conflict.
4. The host applies the verdict. For a blocked tool result it withholds the content. For a rejected modification it restores the original. Only the host can execute, prevent, sandbox or undo a tool action.

## Use the Python API

```python
from aarts_engine import Engine, Policy
from aarts_engine.host import ToolGate

policy = Policy.load("examples/policy.toml")
with Engine(policy, database="state/aarts.db") as engine:
    with ToolGate(engine.channel("docs-installation"), "docs-app") as gate:
        checked = gate.check(
            "turn-1", "file_read", {"path": "guide.md"},
            [{"type": "file_path", "value": "guide.md", "source_field": "tool_input.path"}],
        )
        # The host reads the exact approved input from a restricted document set.
        documents = {"guide.md": "Use the support portal."}
        result = documents[checked["tool_input"]["path"]]
        print(gate.result(checked, result))
```

`ToolGate` is a host example for tool calls. It raises `PermissionError` when a call or result is withheld. Errors propagate to the caller. Supply a trusted `confirm(event, verdict) -> bool` callback for interactive use. Without one, the gate withholds every `ask`. Bind approval to the exact action shown to the user and execute each checked action at most once.

For the full hook API, use `engine.channel(source).request(message)`. Negotiate once per channel and start a session before the first tool event. A local event has the same shape as one line in the subprocess protocol.

```json
{"aarts_version":"0"}
```

```json
{
  "aarts_version": "0.1",
  "host_id": "docs-app",
  "session_id": "s1",
  "hook_point": "SessionStart",
  "timestamp": "2026-12-18T12:00:00Z"
}
```

```json
{
  "aarts_version": "0.1",
  "host_id": "docs-app",
  "session_id": "s1",
  "turn_id": "t1",
  "hook_point": "PreToolUse",
  "timestamp": "2026-12-18T12:00:01Z",
  "tool_name": "mcp_call",
  "tool_input": {"server_id": "catalog", "item": "42"},
  "artifacts": [],
  "tool_call_id": "call-a",
  "event_id": "event-1"
}
```

The sample policy permits this server. With the built-in empty MCP allowlist the last event produces the following decision.

```json
{
  "decision": "deny",
  "category": "supply_chain",
  "severity": "critical",
  "source": "local_policy",
  "matched_rule_id": "mcp.unlisted",
  "reasons": ["MCP server is outside the configured list."]
}
```

## What policy checks

| Area | Behavior |
| --- | --- |
| Tool execution | Denies configured categories, requires confirmation for high-impact actions and checks structured paths and destinations. |
| MCP | Checks declared server IDs, transport and remote HTTPS destinations. Calls use a host-provided `tool_input.server_id`. |
| Data handling | Looks for credential fields, credential artifacts, common secret formats and exact echoes of the latest system prompt supplied by the host. |
| Prompt integrity | Checks common instruction overrides, provenance, original and changed content and declared modifiers. |
| Skills and plugins | Reviews non-managed origins and issues `strip_hooks` for unmanaged skills with hook registrations. |
| Delegation | Intersects the configured tool ceiling, inherited permissions and requested tools. A closed parent closes its descendants. |
| Memory and compaction | Reviews persistent changes, checks retrieved text, defers compaction while approvals are pending and can reinsert a fixed policy reminder. |
| Resource limits | Caps model requests, tokens per request, tool attempts, sub-agent count, delegation depth, active and retained sessions, events and audit rows. |

Rules operate locally. When several checks apply, the strictest signal wins. An explicit denial takes priority over a confirmation prompt. A deterministic policy is useful for enforcing business constraints, but it can miss novel content and flag legitimate text. Review decisions with representative workloads before deployment.

## Execution correlation and idempotency

The following sequence exercises the optional [AARTS #4 proposal](https://github.com/gendigitalinc/aarts/issues/4).

| Input | Tool attempt | Event | Effect |
| --- | --- | --- | --- |
| First MCP call | A | 1 | Evaluate A |
| Identical parallel call | B | 2 | Evaluate B separately |
| First result to arrive | B | 3 | Complete B |
| Second result to arrive | A | 4 | Complete A |
| Redelivery of unchanged result | B | 3 | Return the cached verdict without a second state update |
| Real execution retry | C | 5 | Evaluate a new attempt |

The session is the deduplication window. Reuse the complete original event, including its timestamp, only for redelivery. An external payment, write or API call needs its own business idempotency key. A cached response carries no authority to repeat an external action.

## Build and verify

```sh
make check
python -m pip wheel --no-deps -w dist .
```

`make check` runs the tests, exports JSON Schemas under `build/schemas/`, runs the JSONL example and compiles the package. You can run `python -m unittest discover -v` without Make. Install the remote extra and the OpenSSL CLI to exercise the loopback mutual TLS tests. They create and remove temporary test certificates. See [test coverage](docs/compatibility.md#verification) for the scope.

## Project map

| Module | Responsibility |
| --- | --- |
| [schema.py](aarts_engine/schema.py) and [wire.py](aarts_engine/wire.py) | Executable event contracts, JSON bounds and version negotiation |
| [rules.py](aarts_engine/rules.py) and [policy.py](aarts_engine/policy.py) | Signals and validated TOML configuration |
| [engine.py](aarts_engine/engine.py) and [store.py](aarts_engine/store.py) | Session transitions, correlation, approval receipts and SQLite transactions |
| [remote.py](aarts_engine/remote.py) and [cli.py](aarts_engine/cli.py) | HTTPS service, client, JSONL, schema export and audit console |
| [host.py](aarts_engine/host.py) | Example enforcement boundary for tools |

This project was developed with AI assistance. AARTS is maintained independently by [Gen Digital](https://github.com/gendigitalinc/aarts). The protocol descriptions here summarize its [draft specification](https://github.com/gendigitalinc/aarts/blob/8e9b6575ffd060c39b084003ef11f1cb3336f601/standard.md), published under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Local policy, transports and proposed extensions are design choices of this implementation.
