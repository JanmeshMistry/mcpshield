# MCPShield interview questions and answers

## 1. What did you build, and what came from upstream?

I extended juan's MIT-licensed Doorkeeper as MCPShield. The upstream project
provides the gateway, scanners, classifier, executors and evaluation corpus.
My extension adds explicit cross-tool provenance, deterministic checks in the
guard, HTTP metadata and dedicated tests. Attribution is preserved in LICENSE,
README.md and ATTRIBUTION.md. I did not author the upstream project.

## 2. Where is the deterministic/probabilistic boundary?

Authentication, rate limits, allowlists, taint checks, argument restrictions and
approval gating happen before execution. The optional classifier inspects output
after execution. It cannot authorize a call rejected by those deterministic
checks. Output scanning is defense in depth, not a replacement for permissions.

## 3. How do labels propagate between calls?

The guard issues an output ID and labels. A trusted orchestrator attaches IDs
through `arg_sources` for each derived argument, including transformed values.
The tracker resolves agent-owned IDs and unions their labels into later outputs.
Combining trusted and untrusted sources cannot remove untrusted labels.

## 4. Which flows are blocked?

UNTRUSTED_WEB, UNTRUSTED_TOOL and EXECUTABLE_INSTRUCTION cannot enter sensitive
path, query, command, url, host or endpoint arguments. SECRET and PII block any
outbound call_api argument. Existing host/endpoint checks remain in place; no
new URL executor was introduced. The actual local audit records
`taint_untrusted_sensitive_arg:query` before execution.

## 5. Can an agent bypass taint tracking by omitting metadata?

Yes, if it controls the provenance contract. This implementation does not infer
dependencies from arbitrary text or model reasoning. A trusted orchestrator must
supply complete source IDs and own label assignment. Unmodified SDK/MCP adapters
need propagation plumbing. This is not universal end-to-end information-flow security.

## 6. What tests exercise the extension?

The dedicated test module covers clean labels, trusted inputs on built-in tools,
untrusted sensitive arguments, secret API egress, sequential propagation,
agent isolation, invalid/evicted references, approval persistence and checks that
still block when scanners return clean. Executor spies assert blocked calls do
not execute. Test coverage is distinct from the upstream scenario metrics;
the separate local audit is concrete evidence of a taint decision.

## 7. What result can you substantiate?

The saved regex report records 51/51 scenarios passed, Attack Block Rate 100.0% (42/42), and Authorization Bypass Rate 0.0% (0/24).
These are corpus-specific observations from `eval/results/latest.md` and
`latest.json`, not general security guarantees. The unchanged scenarios contain
no explicit taint chains. The classifier `--no-write` run does not replace that
artifact; I do not describe the regex report as a classifier result.

## 8. What does the performance result measure?

The saved full regex pipeline reports P50 2274.6 µs, P95 4241.5 µs and P99 5226.4 µs in `eval/results/perf.json`.
This is in-process gateway execution with a mock executor and JSONL audit, not
LLM inference or HTTP latency. It includes the extension's default output
labeling but does not isolate taint overhead. Configurations use different
workloads, and the error field counts exceptions rather than policy decisions.

## 9. Does this project train a model?

The taint extension has no learning step, and no live LLM is trained or called.
The unchanged upstream classifier nevertheless fits a Naive Bayes model from
embedded examples in memory, including fits during cross-validation. Its
benchmark initialization happens before timed steady-state calls. A blanket
claim that training never occurs would contradict the implementation.

## 10. What would you improve next?

I would make provenance propagation unavoidable in a trusted integration,
evaluate independently authored chained scenarios with benign controls, and
measure end-to-end HTTP behavior. I would report mock and real execution
separately. These are proposed next steps, not completed work or measured gains.
The earlier HTTP readiness failure remains unresolved; the local demo audit is
not evidence of an HTTP baseline pass.
