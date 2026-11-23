# MCPShield

MCPShield extends [Doorkeeper](https://github.com/juan-s001/Doorkeeper) by **juan**,
licensed under MIT. See [ATTRIBUTION.md](ATTRIBUTION.md) and [LICENSE](LICENSE).
The upstream gateway supplies authentication, allowlists, rate limits, argument
validation, approvals, auditing and output scanning. MCPShield adds explicit
cross-tool taint tracking to the deterministic guard. The probabilistic
classifier is unchanged. There is no memory-system integration.

## Run locally

Python 3.10+; runtime uses only the standard library. From this checkout:

```sh
./run.sh
# Equivalent (use your Python executable on Windows):
python3 -m doorkeeper.server
curl http://127.0.0.1:8080/health
# {"status": "ok"}
```

The distribution is named `mcpshield`; Python imports remain `doorkeeper` for
compatibility. No published MCPShield package is claimed. Mock tools remain
the default. Upstream real `ls` execution and shell hooks need Unix-compatible
tools. See the inherited [docs/](docs/) for upstream configuration and examples.

## Cross-tool taint tracking

Labels: `TRUSTED_SYSTEM`, `USER_CONTROLLED`, `UNTRUSTED_WEB`, `UNTRUSTED_TOOL`,
`SECRET`, `PII`, `EXECUTABLE_INSTRUCTION`.

Delivered outputs receive a guard-issued `output_id` and `output_labels`.
API outputs default to `UNTRUSTED_WEB`; other tool outputs default to
`UNTRUSTED_TOOL`. Existing deterministic regex patterns also mark secrets, PII,
and instruction patterns. Sensitivity labels survive redaction conservatively.
The trusted application can configure `Guard(tool_output_labels={...})` or call
`track_source(agent_key, text, labels)` to label system/user/external inputs.
Agents must not control these label assignments.

The orchestrator passes prior output IDs in `arg_sources`, mapping each derived
argument name to a list of source IDs. Transforming or combining a value must
preserve those dependencies. All referenced labels propagate into the next
output. A trusted label never cancels an untrusted label.

```python
from doorkeeper.guard import Guard

guard = Guard()
key = "key-research-123"
web = guard.handle(key, "call_api", {"host": "api.internal.example"})
decision = guard.handle(
    key, "query_db", {"query": "SELECT * FROM findings"},
    arg_sources={"query": [web.output_id]},
)
assert decision.decision == "BLOCK"
assert decision.reason == "taint_untrusted_sensitive_arg:query"
```

HTTP `POST /tool` accepts `arg_sources` alongside `tool` and `args`, and returns
output IDs and labels. Approval responses include them too. Existing requests
without provenance preserve upstream behavior.

- `UNTRUSTED_WEB`, `UNTRUSTED_TOOL`, or `EXECUTABLE_INSTRUCTION` in `path`, `query`,
  `command`, or `url` blocks before execution or approval creation.
- `host` and `endpoint` are protected too: these are the upstream API executor's
  actual destination fields. This extension does not add a URL executor.
- `SECRET` or `PII` in any `call_api` argument blocks outbound propagation.
- Nested sensitive keys inherit their enclosing argument's labels.
- `TRUSTED_SYSTEM`, `USER_CONTROLLED`, and empty labels pass the taint check;
  all original policy and scanner checks still apply.
- Unknown, malformed, evicted, or other-agent source IDs fail closed. Each Guard
  keeps at most 1,024 output IDs in memory. IDs do not survive restart; pending
  approvals retain their already-validated inherited label snapshot.

## Scope and limitations

This is explicit provenance, not automatic tracking of arbitrary strings or
LLM reasoning. A trusted orchestrator must attach every dependency; omitted
metadata cannot be detected. Plain strings and unmodified upstream SDK/MCP
adapters do not carry provenance automatically. The supported sequence path is
`Guard.handle` or HTTP `/tool`; external `validate`/`scan_result` integrations
need their own propagation plumbing. No universal prompt-injection prevention,
semantic secret discovery, or production isolation claim is made.

Taint decisions use label sets and deterministic rules, never classifier scores.
They can block a valid-looking argument even when a scanner misses an injection.
This guarantee depends on truthful, complete provenance.

