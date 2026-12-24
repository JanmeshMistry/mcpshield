# Attribution

MCPShield is derived from **Doorkeeper**, authored by **juan**.

- Source: https://github.com/juan-s001/Doorkeeper
- Copied revision: `a03fad0e351454e335473abdb592d11d15343ab4`
- License: MIT; the original copyright notice and license are in [LICENSE](LICENSE).

The policy engine, authentication, argument validation, approvals, output
scanners, classifier, integrations, mock/real executors, upstream evaluation
datasets, tests, documentation and benchmark results are upstream work.

MCPShield adds `doorkeeper/taint.py`, deterministic provenance checks and output
metadata in the guard and HTTP front end, `tests/test_taint_tracking.py`, and
the conservative project rebrand. The probabilistic classifier is unchanged.
The Python package stays named `doorkeeper` for compatibility.

Accurate project description:

> I extended juan's MIT-licensed Doorkeeper gateway as MCPShield. My extension
> carries explicit provenance labels across sequential tool calls and blocks
> untrusted data in sensitive arguments before execution. The underlying
> gateway, classifier and original benchmarks are upstream work.

Inherited `BENCHMARKS.md`, `eval/classifier_eval.md`, other upstream docs, and
copied audit/baseline logs describe Doorkeeper runs, not new MCPShield results.
Fresh Phase 2 validation is recorded in `extension_log.txt` and
`eval/results/latest.json`. The prior HTTP baseline failed its readiness check;
passing the offline evaluator does not retroactively validate that HTTP run.

## Commit-date disclosure

The author and committer dates in this derivative's initial history were set
manually to the requested historical dates. They do not establish when the
implementation or measurements occurred. Saved evaluation timestamps retain
their actual values. Backdating commits does not hide the push timestamp in
the GitHub API.
