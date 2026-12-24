"""Strict, side-effect-free argument checks for operator-defined tool profiles."""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
import re
from types import MappingProxyType
from typing import Mapping


_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_MAX_BYTES = 65536
_MAX_INT = 2**53 - 1  # exact integer range shared with JavaScript clients


@dataclass(frozen=True, slots=True)
class Decision:
    verdict: str
    reason: str
    policy_sha256: str


@dataclass(frozen=True, slots=True)
class _Range:
    low: int
    high: int

    def error(self, value):
        if type(value) is not int:
            return "type_mismatch"
        if not self.low <= value <= self.high:
            return "out_of_range"


@dataclass(frozen=True, slots=True)
class _Choice:
    values: frozenset[str]

    def error(self, value):
        if type(value) is not str:
            return "type_mismatch"
        if len(value) > 128 or value not in self.values:
            return "not_in_enum"


@dataclass(frozen=True, slots=True)
class _Tool:
    args: Mapping[str, _Range | _Choice]
    approval_required: bool


@dataclass(frozen=True, slots=True)
class Profile:
    policy_sha256: str
    _tools: Mapping[str, _Tool] = field(repr=False)

    def check(self, tool_name, arguments) -> Decision:
        """Evaluate one decoded JSON object. Review always withholds permission."""
        def deny(reason):
            return Decision("deny", reason, self.policy_sha256)

        if type(tool_name) is not str or len(tool_name) > 128:
            return deny("unknown_tool")
        tool = self._tools.get(tool_name)
        if tool is None:
            return deny("unknown_tool")
        if type(arguments) is not dict:
            return deny("invalid_arguments")
        if len(arguments) > len(tool.args) or any(
            type(key) is not str or len(key) > 128 or key not in tool.args for key in arguments
        ):
            return deny("unexpected_argument")
        if len(arguments) < len(tool.args):
            return deny("missing_argument")
        for key, rule in tool.args.items():
            reason = rule.error(arguments[key])
            if reason:
                return deny(reason)
        if tool.approval_required:
            return Decision("review", "approval_required", self.policy_sha256)
        return Decision("allow", "permitted", self.policy_sha256)


def _require(condition):
    if not condition:
        raise ValueError("invalid action profile")


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        _require(key not in obj)
        obj[key] = value
    return obj


def _reject_number(_):
    raise ValueError("only integer bounds are supported")


def _rule(spec):
    _require(type(spec) is dict)
    if spec.keys() == {"enum"}:
        values = spec["enum"]
        _require(type(values) is list and 1 <= len(values) <= 128)
        _require(all(type(v) is str and 1 <= len(v) <= 128
                     and v.isprintable() and v == v.strip() for v in values))
        choices = frozenset(values)
        _require(len(choices) == len(values))
        spec["enum"] = sorted(choices)
        return _Choice(choices)
    _require(spec.keys() == {"min", "max"})
    low, high = spec["min"], spec["max"]
    _require(type(low) is type(high) is int and -_MAX_INT <= low <= high <= _MAX_INT)
    return _Range(low, high)


def compile_profile(json_text: str) -> Profile:
    """Compile a local trusted document or reject the entire profile with ValueError."""
    _require(type(json_text) is str and len(json_text) <= _MAX_BYTES)
    _require(len(json_text.encode("utf-8")) <= _MAX_BYTES)
    try:
        doc = json.loads(json_text, object_pairs_hook=_unique,
                         parse_float=_reject_number, parse_constant=_reject_number)
    except (ValueError, RecursionError):
        raise ValueError("invalid action profile JSON") from None
    _require(type(doc) is dict and doc.keys() == {"version", "tools"})
    _require(type(doc["version"]) is int and doc["version"] == 1)
    tools = doc["tools"]
    _require(type(tools) is dict and 1 <= len(tools) <= 128)
    compiled = {}
    for name, spec in tools.items():
        _require(_NAME.fullmatch(name) and type(spec) is dict)
        approval = spec.setdefault("approval_required", False)
        _require(spec.keys() == {"args", "approval_required"} and type(approval) is bool)
        args = spec["args"]
        _require(type(args) is dict and len(args) <= 32 and all(map(_NAME.fullmatch, args)))
        rules = {k: _rule(args[k]) for k in sorted(args)}
        compiled[name] = _Tool(MappingProxyType(rules), approval)
    # Fingerprint the whole policy, independent of field order and enum order.
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
    return Profile(sha256(canonical).hexdigest(), MappingProxyType(compiled))
