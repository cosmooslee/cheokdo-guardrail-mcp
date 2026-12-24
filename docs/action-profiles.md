# Operator-defined action profiles

Use a narrow contract when integrating an unfamiliar tool. The operator lists
every admissible action, every required argument and each argument's complete
range or set of choices. This optional component evaluates proposals only.
It has no execution, dispatch, spending, approval or policy-update operation.

## Example

Save this UTF-8 JSON in a trusted directory as `profile.json`. Give write
access only to its owner. Keep the file, its ancestors and the checkout
outside any untrusted workspace.

```json
{
  "version": 1,
  "tools": {
    "package_search": {
      "args": {
        "region": {"enum": ["busan", "ulsan"]},
        "limit": {"min": 1, "max": 50}
      }
    },
    "select_carrier": {
      "approval_required": true,
      "args": {
        "carrier": {"enum": ["fleet_a", "fleet_b"]},
        "quote_krw": {"min": 1, "max": 300000}
      }
    }
  }
}
```

Run a separate stdio server with Python 3.10+ from the repository root.

```sh
python3 -B -E -s -m nomos_v2.profile_stdio --profile /absolute/path/to/profile.json
```

The launcher selects one regular file, rejects a symlink or group/world
write permissions, and reads it once. Restart to load changes. Both the
profile and MCP requests are capped at 65,536 bytes, including the newline
for each request. After the MCP initialization handshake, the sole tool
`cheokdo_check_profile` accepts an object like this one.

```json
{"tool_name": "package_search", "arguments": {"region": "busan", "limit": 5}}
```

| Proposed action | Verdict | Reason |
| --- | --- | --- |
| Search Busan with limit 5 | `allow` | `permitted` |
| Search Busan with limit 51 | `deny` | `out_of_range` |
| Select fleet_a for KRW 80,000 | `review` | `approval_required` |
| Add an `approved` field to that proposal | `deny` | `unexpected_argument` |
| Select fleet_c | `deny` | `not_in_enum` |
| Request an unlisted action | `deny` | `unknown_tool` |

Check the verdict explicitly. Both `review` and `deny` set MCP `isError` to
true. Treat any missing or malformed verdict as a refusal. Review requires
a separate trusted approval process. An allow verdict applies only to the
proposal being checked. A trusted executor still needs its own authorization,
input validation and execution controls. The P2-H dispatch broker continues
to enforce its sealed order catalog independently.

The stdio server applies the existing advisory verifier after a successful
contract match, with its fixed default USD ceiling and DNS lookups disabled.
It can tighten either `allow` or `review` to `deny` with reason
`advisory_denied` or `advisory_unavailable`. Use explicit unit names such as
`quote_krw` for other currencies. The verifier recognizes generic fields such
as `amount` as USD. No currency conversion occurs. Each session accepts up
to 16,384 distinct JSON-RPC request IDs. Reconnect at the limit. The ID
check only covers one session and supplies no business-level idempotency.

## Python integration

```python
from pathlib import Path
from nomos_v2.profile_stdio import assess, load_profile

profile = load_profile(Path("/absolute/path/to/profile.json"))
args = {"carrier": "fleet_a", "quote_krw": 80000}
decision = assess(profile, "select_carrier", args)
assert decision.verdict == "review"
```

For contract checks alone, use `nomos_v2.action_profile.compile_profile(text)`
and `profile.check(name, args)`. Pass a decoded object from a strict parser
that rejects duplicate keys. A Python dict cannot recover duplicate fields
discarded by another parser.

- Tool and argument names are 1–128 characters matching
  `[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}`. Names and choices are case sensitive.
- List 1–128 tools and 0–32 required arguments per tool. Additional keys,
  unknown fields and undeclared tools fail closed. `approval_required` is
  a boolean and defaults to false.
- Use inclusive integer bounds within ±9,007,199,254,740,991 or a list of
  1–128 distinct printable strings, each 1–128 characters with no leading
  or trailing whitespace. The checker performs no type coercion.
- Invalid profiles raise `ValueError`. A decision contains only `verdict`,
  `reason` and `policy_sha256`. The digest identifies the normalized profile
  across key order, enum order and explicit default values. It excludes
  caller inputs and verifier code, and authenticates neither the operator
  nor the resulting verdict.

Run the offline tests with `python3 -BS -m unittest discover -s tests -p test_action_profile.py`.
