"""Small deterministic pieces: CVSS, the noise gate, model routing."""
from __future__ import annotations

import pytest

from m0nster import cvss, models, noise


@pytest.mark.parametrize("vector,score,sev", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "Medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7, "Low"),
])
def test_cvss31_reference_scores(vector, score, sev):
    s, v = cvss.score31(vector)
    assert s == score and v.lower() == sev.lower()


def test_noise_catalog_size_and_shape():
    assert len(noise.CATALOG) == 119
    for c in noise.CATALOG:
        assert c["id"] and c["argument"] and c["answer"] and c["outcome"]


def test_noise_check_matches_classic_closures():
    ids = {m["id"] for m in noise.check("Missing security headers on login page")}
    assert "missing-security-headers" in ids
    ids = {m["id"] for m in noise.check("Self-XSS in my own profile name")}
    assert "self-xss" in ids


def test_presets_cover_every_role():
    for k, p in models.PRESETS.items():
        assert set(p["roles"]) == set(models.ROLES), k
        assert p["label"] and p["price"], k


def test_exact_agent_pin_routes_to_a_local_agent():
    mc = models.default_models("max5")
    mc["agents"]["validator"] = "claude-opus-5"
    route = models.route_table(mc)["agents"]["validator"]
    assert route["invoke"] == "m0n-validator" and route["exact"] == "claude-opus-5"


def test_alias_pins_become_env_overrides():
    mc = models.default_models("max5")
    mc["pins"]["opus"] = "claude-opus-5"
    patch = models.settings_patch(mc)
    assert patch["_env"]["ANTHROPIC_DEFAULT_OPUS_MODEL"] == "claude-opus-5"   # settings_gen moves it under env


def test_model_ids_are_validated():
    assert models.valid_model("claude-opus-5-5") and models.valid_model("opus[1m]")
    assert not models.valid_model("opus; rm -rf /") and not models.valid_model("")
