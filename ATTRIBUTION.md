# Attribution and contribution scope

MCPShield is an open-source research extension of [Doorkeeper](https://github.com/juan-s001/Doorkeeper) by **juan** (GitHub: **juan-s001**).

- Upstream revision: [a03fad0e351454e335473abdb592d11d15343ab4](https://github.com/juan-s001/Doorkeeper/tree/a03fad0e351454e335473abdb592d11d15343ab4)
- Original copyright: Copyright (c) 2026 juan
- License: MIT; see [LICENSE](LICENSE).

## MCPShield contributions

[Janmesh Mistry](https://github.com/JanmeshMistry) developed the cross-tool taint tracking extension, including:

- Guard-issued output IDs and deterministic provenance labels.
- Propagation of labels across tool calls using explicit argument-source dependencies.
- Enforcement rules for sensitive arguments and outbound secret/PII propagation.
- Agent-scoped source tracking, bounded retention, and rejection of invalid source IDs.
- Integration with the existing guard and HTTP tool interface, focused acceptance tests, and extension documentation.

Implementation and tests: [taint tracking module](doorkeeper/taint.py), [guard integration](doorkeeper/guard.py), [HTTP interface](doorkeeper/server.py), and [taint tracking tests](tests/test_taint_tracking.py).

## Inherited work

The original gateway, scanners, classifier, tests and evaluation are upstream work. Existing policy enforcement, tool implementations, adapters and original evaluation scenarios are not claimed as original MCPShield contributions. The extension reuses those mechanisms and adds explicit provenance-aware enforcement. See the [README](README.md) for scope, limitations and validation evidence.

## Publication history

Author and committer dates in the initial derivative history are manually set historical dates, not evidence of implementation time. Backdating does not hide the push timestamp in the GitHub API. Measurement artifacts retain actual dates.

The [initial attribution record](https://github.com/JanmeshMistry/mcpshield/blob/abe2badbe3ac68dd9db050147aa25a60204f9b5f/ATTRIBUTION.md) remains available in Git history.
