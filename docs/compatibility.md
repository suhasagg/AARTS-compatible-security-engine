# AARTS v0.1 compatibility

Target [draft 8e9b6575](https://github.com/gendigitalinc/aarts/blob/8e9b6575ffd060c39b084003ef11f1cb3336f601/standard.md). Section 6.3 enumerates 20 hooks including `PostAskResolution`. The table below gives the earliest host level in that section. A host must still implement the lifecycle, user interface, provenance, enforcement and failure-policy requirements in the draft.

## Hook coverage

| Hook | Level | Engine behavior |
| --- | --- | --- |
| `SessionStart` | 1 | Establish a scoped session, check environment data and request confirmation for a declared project configuration. |
| `PreToolUse` | 1 | Evaluate inputs, artifacts, tool category, budgets, prompt provenance, child permissions and destination policy. |
| `PrePluginLoad` | 2 | Check registration content and prompt for non-managed sources. |
| `PreSkillLoad` | 2 | Check skill text, request confirmation or return `strip_hooks`. |
| `PostInputProcessing` | 2 | Reject inconsistent metadata and changes without a managed modifier. |
| `PreLLMRequest` | 2 | Check assembled content, per-request token count when supplied and session model budget. Remember a digest of the supplied system prompt. |
| `PostToolUse` | 2 | Check a correlated attempt when supplied. Scan the result and declared side effects before returning data to the model. |
| `PostAskResolution` | 2 | Match the returned original verdict, session, hook, turn when present and approval expiry. Consume the pending approval. |
| `SessionEnd` | 3 | Close the session and all descendants. Keep a tombstone until expiry. |
| `PreMCPConnect` | 3 | Check the server ID, network endpoint or local transport, declared content and source. |
| `PreUserInput` | 3 | Check raw text and supplied attachment metadata. |
| `PostLLMResponse` | 3 | Check response text, an exact system prompt echo and planned actions. |
| `PreCompact` | 3 | Review the input and defer compaction while approvals are outstanding. |
| `PostCompact` | 3 | Check modified content and, following an engine denial, request a static reminder via `inject_context`. |
| `PreToolInputModification` | 3 | Reject non-managed changes and check modified inputs. Evaluate final arguments in `PreToolUse`. |
| `PreSubAgentSpawn` | 3 | Reserve a scoped child and return a bounded `permitted_tools` list. |
| `PostSubAgentResult` | 3 | Review content returned to the parent. |
| `PreOutputDeliver` | 3 | Check the final text for credential patterns, an exact system prompt echo and instruction overrides. |
| `PreMemoryRead` | 3 | Review the supplied stored content before it enters context. |
| `PreMemoryWrite` | 3 | Review new content and request confirmation for instructions or writes without an explicit user request. |

## Host contract

- Send `{"aarts_version":"0"}` or `{"aarts_version":"0.1"}` as the first message. The major-version example in §4.2 is illustrative. This implementation accepts major 0 and draft 0.1 only. An incompatible handshake disables delivery until a compatible one succeeds.
- Include `host_id`, `session_id`, `timestamp`, `aarts_version` and `hook_point` on every event. Use an ISO 8601 date-time, a lowercase kebab-case host ID and nonempty identifiers. The implementation bounds most identifiers to 256 non-whitespace characters. Supply the required fields and extensions in sections 6 and 8 of the draft. Unknown additional fields are allowed for forward compatibility and ignored by policy unless specifically documented.
- Map native tools to the 13 categories in §7. For `other` include `tool_name_native`. Provide the input, artifact list and the origin field of each artifact extracted from a known field. Classification and complete extraction are host responsibilities. Preserve original data during evaluation and redact credential artifacts at the source as appropriate.
- The engine reads resource targets from structured fields. Files use `path`, `file`, `filename`, `file_path`, `target` or a `file_path` artifact. A web request requires a top-level `url`. An MCP invocation requires `tool_input.server_id`. These field conventions are local adapter choices. Include applicable URL and path artifacts for compound tools.
- Enforce `deny` before execution. On a rejected modification retain the original value. On a denied `PostToolUse` withhold the result or sanitize it before delivery. A completed action cannot be rolled back by this engine. Never act on an unrecognized directive or an invalid reply as if it were a valid permission.
- For `ask` show the user the exact proposed action and reason. Without interactive prompting, withhold the action. Submit the complete original verdict unchanged in `PostAskResolution` with the original hook and user choice. For hooks preceding a turn, supply a host-assigned turn ID on feedback. Preserve all fields, including the engine-generated `directives.approval_id`. This opaque correlation value is a local extension.
- All six resolution values are accepted. The default implementation only updates the current attempt. Persistent or generalized trust decisions require a separate user-managed policy. It never infers a standing grant from feedback. It does not advertise persistent suggestions.
- `SessionEnd` and `PostAskResolution` are notifications in the draft. Our message bindings return an acknowledgement for framing. A feedback acknowledgement is not an authorization for another action. The example `ToolGate` also checks that the engine accepted the approval before it returns control to the host.
- Respect `strip_hooks` before registering skill hooks, `permitted_tools` before dispatch and `inject_context` before using compacted context. A host must enforce the child ceiling independently, including on engine failure. When reporting a parent scope use `parent_permissions.permitted_tools` as a list of category names. An unrecognized nonempty scope is denied. Use the reserved `sub_agent_id` as the child's session ID on the same host and trusted source.
- Each verdict carries one primary rule. Local checks prioritize `deny` over `ask` over `allow` with stable first-match ordering on ties. Aggregating independent security engines is a host decision under §12.

## Optional extensions

The engine implements local experiments related to [remote channels (#3)](https://github.com/gendigitalinc/aarts/issues/3) and [execution correlation (#4)](https://github.com/gendigitalinc/aarts/issues/4). These proposals are independent of the pinned AARTS draft.

| Identifier | Scope | Rule |
| --- | --- | --- |
| `event_id` | Source, host, session | One immutable hook delivery. A duplicate must have the same canonical JSON content. A changed timestamp constitutes a new payload. |
| `tool_call_id` | Source, host, session | One tool attempt, shared by pre and post events. A second pre with this ID conflicts unless it is an exact delivery replay. |
| `directives.approval_id` | Pending user question | Random 128-bit identifier. It expires after the configured interval or the session, whichever ends first. |
| `X-AARTS-Request-ID` | HTTP request and response | Optional lowercase hexadecimal correlation header. The supplied client generates a fresh value per round trip and checks the reply. |

Without `event_id`, a delivery is evaluated independently. Without `tool_call_id`, there is no cross-event pairing. For full correlation supply both at every relevant step. A response matches a permitted call only when the turn, canonical category, input and native name for `other` agree. Allocate new IDs for a real retry. If a tool input changes after checking, discard the old permit and evaluate the final input again.

## Verification

| Test module | Checks |
| --- | --- |
| [Contract](../tests/test_contract.py) | Every hook, required fields, all categories, exported schemas, handshake, JSON framing, real subprocess |
| [Policy](../tests/test_policy.py) | Approval precedence, trust sources, data, paths, URLs, MCP, memory, child tools and prompt handling |
| [State](../tests/test_state.py) | Out-of-order results, duplicates, conflicts, budgets, expiry, closure, rollback, multiple connections, restarts, approval binding, host gate and audit privacy |
| [HTTPS](../tests/test_https.py) | Real loopback mTLS, negotiated requests, consent, client isolation, missing credentials and hostname verification |

JSON Schema describes the wire shape. Additional runtime checks handle timestamp parsing, frame complexity, policy and lifecycle state. This suite is specific to this implementation. It does not measure threat detection rates or certify any third-party agent platform.
