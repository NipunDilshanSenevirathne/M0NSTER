"""The unattended campaign runner (Autopilot's optional auto-hunt loop).

When Autopilot is engaged with campaign on, the daemon drives a recon -> hunt -> validate
pipeline on its own: one mission at a time, a gap between them, the ranked surface fed into
each hunt. It only ever *starts missions the operator could start by hand* - the scope lock,
the guard and the auto-approver still gate everything those missions do. The planner is a pure
function so it can be unit-tested without a live Claude CLI."""
from __future__ import annotations

from . import audit, events, findings, graph
from .paths import Eng
from .util import now, read_json, write_json_atomic

MAX_HUNTS = 6   # ranked-surface hunts before the campaign moves on to validation


def _state(eng: Eng) -> dict:
    return read_json(eng.state / "campaign.json", None) or {"phase": "recon", "hunts": 0, "last_ts": 0, "started": now()}


def _save(eng: Eng, st: dict) -> None:
    write_json_atomic(eng.state / "campaign.json", st)


def reset(eng: Eng, by: str = "operator") -> None:
    write_json_atomic(eng.state / "campaign.json", {"phase": "recon", "hunts": 0, "last_ts": 0, "started": now()})
    audit.append(eng, by, "campaign.reset", {})


def plan(st: dict, *, alive: bool, gap_ok: bool, program_domain: str, rank: list[dict],
         findings_to_validate: int, max_hunts: int = MAX_HUNTS) -> tuple[dict | None, dict]:
    """Decide the next mission (or None to wait). Pure: no I/O, fully testable."""
    if alive or not gap_ok:
        return None, st
    phase = st.get("phase", "recon")
    nxt = dict(st)
    if phase == "recon":
        nxt.update(phase="hunt", hunts=0)
        prompt = (f"Autopilot campaign, recon phase. Map the in-scope attack surface quietly for {program_domain or 'the engagement'}: "
                  "subdomains, live hosts, JavaScript endpoints, parameters and auth flows. Respect the scope lock and the "
                  "noise profile. Rank the surface by user data, money and account control. Recon only - do not report findings.")
        return {"kind": "recon", "prompt": prompt}, nxt
    if phase == "hunt":
        done = int(st.get("hunts", 0))
        targets = [r["value"] for r in (rank or []) if not r.get("tested")][:6]
        if targets and done < max_hunts:
            nxt["hunts"] = done + 1
            tlist = ", ".join(targets)
            prompt = (f"Autopilot campaign, hunt phase {done + 1}/{max_hunts}. Work these ranked in-scope targets: {tlist}. "
                      "Follow /m0nster:hunt: model each surface, run deterministic experiments, and only record findings backed "
                      "by a sealed CONFIRMED verdict. Check closed ground first and respect the scope lock and rules of engagement.")
            return {"kind": "hunt", "prompt": prompt}, nxt
        nxt["phase"] = "validate"
        return None, nxt   # fall through to validate on the next tick
    if phase == "validate":
        nxt["phase"] = "idle"
        if findings_to_validate > 0:
            prompt = ("Autopilot campaign, validation phase. Independently re-run the experiments behind every candidate and "
                      "confirmed finding. Promote only what reproduces with a sealed CONFIRMED verdict; send the rest to closed ground.")
            return {"kind": "validate", "prompt": prompt}, nxt
        return None, nxt
    return None, st   # idle: campaign stays engaged but launches nothing until the operator acts


def tick(daemon, cfg: dict, apc: dict) -> None:
    eng = daemon.eng
    st = _state(eng)
    alive = any(m.alive() for m in daemon.missions.missions.values())
    gap = int(apc.get("campaign_gap_s", 45))
    gap_ok = (now() - int(st.get("last_ts", 0))) >= gap
    if alive or not gap_ok:
        return
    fs = findings.stats(eng).get("by_status", {})
    to_validate = int(fs.get("candidate", 0)) + int(fs.get("confirmed", 0))
    rank = graph.rank(eng, 12)
    domain = (cfg.get("program", {}) or {}).get("url", "") or (cfg.get("name") or "")
    action, new_st = plan(st, alive=alive, gap_ok=gap_ok, program_domain=domain, rank=rank, findings_to_validate=to_validate)
    if new_st != st:
        _save(eng, new_st)
    if not action:
        return
    try:
        res = daemon.missions.start(action["prompt"], kind=action["kind"], agent="m0nster:commander")
        new_st["last_ts"] = now()
        new_st["last_mission"] = res.get("id")
        _save(eng, new_st)
        events.emit(eng, "campaign.mission", f"Autopilot campaign started {action['kind']} mission {res.get('id')} "
                    f"(phase now {new_st['phase']})", actor="autopilot", level="info")
    except RuntimeError as e:
        # at the mission cap, or no Claude CLI: wait and retry on a later tick
        new_st["last_ts"] = now() - gap + 10
        _save(eng, new_st)
        events.emit(eng, "campaign.wait", f"Campaign holding: {e}", actor="autopilot", level="info")
