# Defense-Claw-Deluxe

Defense-Claw-Deluxe is a fork of [Cisco AI Defense's DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw)
(Apache-2.0; upstream code remains Cisco's — see `LICENSE` and `NOTICE`).
The fork tracks upstream and adds one deliberate delta, documented here so
the divergence is never a surprise: **a fail-closed named policy for
single-operator deployments**.

## The Deluxe delta

### 1. The `deluxe` policy bundle (`policies/deluxe.yaml`)

Upstream ships three named policies: `default` (balanced), `strict`
(lockdown) and `permissive` (development). Deluxe adds a fourth, `deluxe`,
registered in `cli/defenseclaw/policy_catalog.py`
(`BUILTIN_POLICY_NAMES`) and in `cli/defenseclaw/commands/cmd_policy.py`
(`BUILTIN_POLICIES`, and as a `policy create --from-preset` base).

`deluxe` starts from `strict`'s floor and closes the lenient gaps strict
leaves open, each by explicit statement rather than by fallback:

| Surface | strict | deluxe |
| --- | --- | --- |
| `skill_actions.low` runtime | enable | **disable** |
| `scanner_overrides` coverage | mcp medium/low, plugin high/medium only | **full matrix for mcp, plugin and skill scanners** |
| plugin MEDIUM | runtime enable | **quarantine / disable / block** |
| mcp HIGH | unstated (falls back to skill_actions) | **quarantine / disable / block, stated** |
| guardrail `secrets` severity | MEDIUM | **HIGH** |

Everything else is strict parity: no allow-list bypass
(`allow_list_bypass_scan: false`), scan on install, deny-by-default
firewall on port 443 only, 30-minute rescan, 1-second enforcement bound,
365-day audit retention, and the same first-party allow-list the shipped
bundles keep in sync.

Activate it with:

```text
defenseclaw policy activate deluxe
```

Upstream behaviour is one flip away, by design:

```text
defenseclaw policy activate default   # or strict, or permissive
```

### Outage behaviour

A named policy does not set the hook fail mode; in upstream's design the
gateway-outage mode follows the active guardrail rule pack's posture
(`pack-default:<tier>` — strict closes, default and permissive open).
Pair the bundle with the strict rule pack so an outage fails closed too:

```text
defenseclaw setup --rule-pack strict
```

An explicitly saved `guardrail.hook_fail_mode: closed` also wins over the
pack default, on any pack. Secure Client deployments are unchanged:
their hooks always fail open, as upstream requires.

## What Deluxe deliberately does not do

- **No changed upstream defaults.** Upstream's design principle is that
  lockdown lives in a named policy, not in altered defaults; the fork
  keeps that. `default`, `strict` and `permissive` are byte-identical
  to upstream, and a test pins their lenient spots as still theirs
  (`cli/tests/test_policy_deluxe.py`).
- **No new rule pack.** A `deluxe` guardrail pack would have to mirror
  the strict pack's rules and would drift from it; the bundle pairs with
  the existing strict pack instead.
- **No new dependencies, daemons or egress.** The delta is one policy
  file, two closed-list registrations and tests.

## Integration seam (proposal, not shipped)

DefenseClaw already speaks a scanner-evidence language
(`schemas/scan-finding-event.json`). Andy's stack runs two other
scanners — IrohRedux (scan documents with `vectors` / `findings` /
`scores`) and SkillSpector — whose findings do not map onto that schema
today. A converter that emits DefenseClaw scan-finding events from an
IrohRedux scan document would let one governance layer consume the
other scanners' evidence. The seam is clean (both formats are JSON,
both are finding-shaped), but the converter is a new tool with its own
test and disclosure surface, so it is recorded here as a proposal for a
separate change rather than forced into this one.

## Credits

Upstream: Cisco Systems, Inc. and the DefenseClaw contributors
(Apache-2.0). The Deluxe delta: Andy and Samus.
