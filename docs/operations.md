# Running the engine

## Deployment boundary

The trusted host owns user consent, canonical tool names, targets, session identifiers, parentage, timeouts, approval presentation and enforcement. Keep the engine and policy files outside agent-writable directories. Do not accept a source identity, policy path or child scope directly from a model. The engine never runs proposed commands, loads plugins, contacts MCP servers or fetches URLs.

Use the embedded channel for a trusted application. Use JSON lines when the application manages a separate process. Use the HTTPS binding with a private client CA for networked hosts.

## Local process

```sh
mkdir -p state
chmod 700 state
aarts-engine stdio --db state/agent.db --source docs-installation \
  --policy examples/policy.toml < examples/quickstart.jsonl
aarts-engine audit --db state/agent.db --limit 10
```

Keep one process alive, write a JSON object per line, flush and read one response per message. The supplied walkthrough uses a fixed session ID. Use an empty database or fresh IDs on subsequent runs. In-memory mode is the stdio default. It forgets all state on exit. A persistent database lets a new worker resume a live session after another version check.

The wire limit is 1 MiB per UTF-8 object. Maximum nesting depth is 48, with up to 50,000 JSON values. Duplicate keys, nonfinite values, invalid Unicode, malformed fields and unknown hooks produce protocol errors. Oversized lines are drained before processing the next message. Stdout carries protocol data only.

## HTTPS with mutual TLS

Install the remote extra. Provision a server certificate with the service DNS name or IP in its subject alternative names and a client certificate for each trusted host installation. Use a dedicated client CA. Every client with a valid certificate issued under this trust policy can submit events. Keep the private keys in protected files. The following paths are examples to replace with your own.

```sh
aarts-engine serve --host 127.0.0.1 --port 8443 \
  --cert /run/aarts/server.pem --key /run/aarts/server.key \
  --client-ca /run/aarts/clients-ca.pem \
  --policy examples/policy.toml --db state/service.db
```

The service requires a verified client certificate and TLS 1.2 or later. The client checks the certificate chain and server hostname. It does not follow redirects. The engine uses the SHA-256 fingerprint of the peer certificate as the source, so a new certificate creates a distinct scope. Open new sessions after rotation. Deploy behind network access controls with direct TLS or TCP passthrough. Terminating TLS before it reaches this service removes the caller identity.

| Request | JSON body | Result |
| --- | --- | --- |
| `POST /v1/version` | `{"aarts_version":"0"}` | Compatibility, engine ID and software version |
| `POST /v1/evaluate` | One AARTS event | Verdict or notification acknowledgement |

Send `Content-Type: application/json`. Each HTTP connection must negotiate first. Use a dedicated connection for a sequence or negotiate on every new connection in a pool. The client serializes requests on its connection. A network error invalidates the channel. Reconnect by negotiating again. No transparent transport retries occur.

```python
from aarts_engine.host import ToolGate
from aarts_engine.remote import RemoteChannel

# Obtain informed consent before enabling transmission for this host.
with RemoteChannel(
    "localhost", 8443,
    server_ca="/run/aarts/server-ca.pem",
    cert="/run/aarts/client.pem",
    key="/run/aarts/client.key",
    consent=True,
) as remote:
    with ToolGate(remote, "docs-app") as gate:
        checked = gate.check("t1", "file_read", {"path": "guide.md"}, [
            {"type": "file_path", "value": "guide.md", "source_field": "tool_input.path"}
        ])
        print(gate.result(checked, {"title": "Guide"}))
```

Use a certificate for `localhost` in this example. The flag records the host's decision in memory. A product integrating this library needs its own disclosure, consent and revocation flow. The server sees complete events. It makes no onward model, reputation, analytics or telemetry calls.

Normal verdicts use HTTP 200 even when the decision is `deny`. Invalid events yield 400. Missing negotiation yields 409. Body timeouts, body limits, unsupported encodings and capacity errors can return 408, 413, 415 and 503 respectively. The client treats any non-200 status as a failed evaluation. Keep the service on a private network. The application limits concurrent handlers to 32 and body reads to five seconds. Set independent connection, per-client rate and idle limits at the deployment boundary.

## Failure behavior

A malformed frame or unavailable store produces an error rather than a fabricated verdict. The draft assigns failure policy to the host. It describes a fail-open default and a configurable fail-closed mode. Select and document the host policy before deployment. The demonstration gate withholds actions on errors and interactive uncertainty. Its behavior is deliberately conservative. Never transmit hook data if channel authentication fails, regardless of the application's action policy.

For a lost reply, first determine whether the host already dispatched the action. Only an unchanged event with the same ID is eligible for cached processing. A closed or expired session cannot be continued. A host should start a new session with a fresh unpredictable ID after expiry or a policy change.

## Storage, audit and scaling

- Use a private local directory on a filesystem with SQLite locking. On POSIX, existing database files must have mode 0600 or stricter. The engine uses write-ahead logging, full synchronous commits and a three-second SQLite busy timeout.
- One transaction commits the verdict, session state, correlation records and audit entry. A failed transaction rolls back all of them. Multiple workers on one machine can share one file with the same policy. Writes serialize. Independent files or replicas do not share deduplication or approval state. Multi-region consensus is outside this implementation.
- The default window is one hour from session creation. Children expire with their parent. The next valid event clears expired rows. Closed sessions count toward the 1,000-session default capacity until expiry. Each session has a 2,000-event default limit. Size these values to fit the installation.
- The local store contains hashed identifiers, event and input fingerprints, policy state, engine-generated verdicts, pending approval metadata and audit fields. It omits raw event bodies, prompts, inputs and tool results. Hashes of predictable values can still be linkable. Protect the directory, journal and backups as sensitive data. Use encrypted storage where needed.
- Audit records contain server time, scope digest, hook, optional identifier digests, outcome, category, severity and rule. Every evaluated denial and approval request is logged. The allow sampling interval is configurable. Default retention is 10,000 rows. An exact redelivery returns the previous response without another audit row.
- Back up a live store with the SQLite backup API or stop writers before copying it. Reopen workers together on a policy change. Existing sessions from a different policy or engine version return `session.policy`. Never restore a stale decision snapshot to authorize a fresh external operation.

## Tuning and limits

Edit a trusted copy of [the policy](../examples/policy.toml) and restart workers to apply it. Unknown fields, invalid types, conflicting tool rules and nonpositive limits stop startup. Review the defaults before connecting real tools. The bundled MCP server ID and domain are illustrative.

The rules inspect structured input and selected English text patterns. They cannot establish intent, validate package publishers, inspect the actual filesystem, resolve symlinks, track redirects or verify the live identity of a destination through metadata alone. Enforce filesystem roots, network routes, package trust and MCP endpoint identity in the host. In particular, granting a shell or generic code tool can authorize actions outside individual path and URL checks. Use an isolated execution environment and give each tool narrow privileges.
