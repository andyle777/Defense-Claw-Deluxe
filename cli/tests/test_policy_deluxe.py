# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for the Defense-Claw-Deluxe fork's ``deluxe`` policy bundle.

Deluxe is the fork's fail-closed named policy for single-operator
deployments (``policies/deluxe.yaml``). These tests pin the delta against
upstream's bundles: the gaps strict leaves open (plugin MEDIUM enabled,
no explicit mcp HIGH override, LOW skills enabled, secrets at MEDIUM)
stay closed in deluxe, and the upstream bundles keep their own values.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from defenseclaw import policy_catalog as pc

_BLOCKING_TIERS = ("CRITICAL", "HIGH", "MEDIUM")
_GOVERNED_SCANNERS = ("mcp", "plugin", "skill")


@pytest.fixture
def policy_dir(tmp_path: Path) -> Path:
    d = tmp_path / "policies"
    d.mkdir()
    return d


def _load(name: str, policy_dir: Path) -> dict:
    path = pc.policy_file(name, policy_dir)
    assert path is not None, f"policy {name!r} not found"
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def test_deluxe_is_a_builtin_named_policy(policy_dir: Path) -> None:
    assert "deluxe" in pc.BUILTIN_POLICY_NAMES
    policies = {p.name: p for p in pc.list_named_policies(policy_dir)}
    deluxe = policies["deluxe"]
    assert deluxe.builtin is True
    assert deluxe.edited is False
    assert deluxe.firewall_default == "deny"
    # mcp, plugin and skill x CRITICAL/HIGH/MEDIUM/LOW, stated in full.
    assert deluxe.scanner_overrides == 12


def test_deluxe_admission_never_bypasses_scan(policy_dir: Path) -> None:
    data = _load("deluxe", policy_dir)
    assert data["admission"]["scan_on_install"] is True
    assert data["admission"]["allow_list_bypass_scan"] is False


def test_deluxe_overrides_block_medium_and_above_everywhere(policy_dir: Path) -> None:
    data = _load("deluxe", policy_dir)
    overrides = data["scanner_overrides"]
    for scanner in _GOVERNED_SCANNERS:
        tiers = {str(tier).upper(): actions for tier, actions in overrides[scanner].items()}
        for tier in _BLOCKING_TIERS:
            actions = tiers[tier]
            assert actions["runtime"] == "disable", (scanner, tier)
            assert actions["install"] == "block", (scanner, tier)
            assert actions["file"] == "quarantine", (scanner, tier)
        # LOW never runs either: a single operator gets no silent pass.
        assert tiers["LOW"]["runtime"] == "disable", scanner


def test_deluxe_skill_actions_fail_closed(policy_dir: Path) -> None:
    data = _load("deluxe", policy_dir)
    actions = data["skill_actions"]
    for tier in ("critical", "high", "medium"):
        assert actions[tier]["runtime"] == "disable", tier
        assert actions[tier]["install"] == "block", tier
    assert actions["low"]["runtime"] == "disable"


def test_deluxe_guardrail_secrets_are_high(policy_dir: Path) -> None:
    data = _load("deluxe", policy_dir)
    assert data["guardrail"]["severity_mappings"]["secrets"] == "HIGH"
    assert data["guardrail"]["block_threshold"] == 2
    assert data["guardrail"]["alert_threshold"] == 1


def test_deluxe_first_party_allow_list_matches_strict(policy_dir: Path) -> None:
    # The shipped bundles keep one allow-list, in sync (see strict.yaml).
    assert _load("deluxe", policy_dir)["first_party_allow_list"] == _load("strict", policy_dir)["first_party_allow_list"]


def test_upstream_bundles_untouched_by_the_delta(policy_dir: Path) -> None:
    # The fork delta is additive: upstream's lenient spots stay upstream's,
    # one `policy activate` away.
    default = _load("default", policy_dir)
    assert default["scanner_overrides"]["mcp"]["HIGH"]["runtime"] == "allow"
    strict = _load("strict", policy_dir)
    assert strict["scanner_overrides"]["plugin"]["medium"]["runtime"] == "enable"
    assert strict["skill_actions"]["low"]["runtime"] == "enable"
