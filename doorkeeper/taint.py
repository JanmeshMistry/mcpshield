"""Explicit, in-process provenance for MCPShield's deterministic guard.

The trusted orchestrator must attach output IDs to derived arguments. This
does not infer data flow from plain strings, LLM reasoning, or persistent memory.
"""

from collections import OrderedDict
from enum import Enum
import uuid

from .scanner import PII_PATTERNS, SECRET_PATTERNS, _is_injection


class Label(str, Enum):
    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    USER_CONTROLLED = "USER_CONTROLLED"
    UNTRUSTED_WEB = "UNTRUSTED_WEB"
    UNTRUSTED_TOOL = "UNTRUSTED_TOOL"
    SECRET = "SECRET"
    PII = "PII"
    EXECUTABLE_INSTRUCTION = "EXECUTABLE_INSTRUCTION"


SENSITIVE_ARGS = frozenset({"path", "query", "command", "url", "host", "endpoint"})
UNSAFE_CONTROL = frozenset({Label.UNTRUSTED_WEB, Label.UNTRUSTED_TOOL,
                            Label.EXECUTABLE_INSTRUCTION})


def labels(values):
    """Validate labels; accept an iterable or a single label."""
    if isinstance(values, str):
        values = [values]
    return frozenset(Label(value) for value in values)


def output_labels(tool, text, inherited=(), source_labels=None):
    source = source_labels if source_labels is not None else {
        Label.UNTRUSTED_WEB if tool == "call_api" else Label.UNTRUSTED_TOOL}
    result = set(labels(source)) | set(labels(inherited))
    # Keep sensitivity labels even when the existing scanner redacts the text.
    if any(pattern.search(text) for pattern, _ in SECRET_PATTERNS):
        result.add(Label.SECRET)
    if any(pattern.search(text) for pattern, _ in PII_PATTERNS):
        result.add(Label.PII)
    if _is_injection(text):
        result.add(Label.EXECUTABLE_INSTRUCTION)
    return frozenset(result)


def _has_sensitive_key(value):
    if isinstance(value, dict):
        return any(key in SENSITIVE_ARGS or _has_sensitive_key(child)
                   for key, child in value.items())
    if isinstance(value, list):
        return any(_has_sensitive_key(child) for child in value)
    return False


def violation(tool, args, arg_labels):
    for name, assigned in sorted(arg_labels.items()):
        # call_api uses host/endpoint upstream; protect all outbound arguments,
        # including a supplied url, from secret/PII propagation.
        if tool == "call_api" and assigned & {Label.SECRET, Label.PII}:
            return "taint_sensitive_egress:" + name
        if (name in SENSITIVE_ARGS or _has_sensitive_key(args[name])) and assigned & UNSAFE_CONTROL:
            return "taint_untrusted_sensitive_arg:" + name
    return None


class TaintTracker:
    """Bounded, agent-key-scoped registry. Guard holds its lock on every access."""

    def __init__(self, max_outputs=1024):
        if max_outputs < 1:
            raise ValueError("max_outputs must be positive")
        self.max_outputs = max_outputs
        self._outputs = OrderedDict()

    def register(self, agent_key, assigned):
        assigned = labels(assigned)
        output_id = uuid.uuid4().hex
        self._outputs[output_id] = (agent_key, assigned)
        while len(self._outputs) > self.max_outputs:
            self._outputs.popitem(last=False)
        return output_id

    def resolve(self, agent_key, args, arg_sources):
        if arg_sources is None:
            return {}
        if not isinstance(arg_sources, dict):
            raise ValueError("arg_sources must map argument names to output IDs")
        resolved = {}
        for name, refs in arg_sources.items():
            if not isinstance(name, str) or name not in args:
                raise ValueError("source argument is absent")
            if not isinstance(refs, list) or not refs:
                raise ValueError("source IDs must be a nonempty list")
            combined = set()
            for ref in refs:
                if not isinstance(ref, str) or ref not in self._outputs:
                    raise ValueError("unknown or evicted output ID")
                owner, assigned = self._outputs[ref]
                if owner != agent_key:
                    raise ValueError("output ID belongs to another agent")
                combined.update(assigned)
            resolved[name] = frozenset(combined)
        return resolved


def union_labels(arg_labels):
    return frozenset().union(*arg_labels.values())
