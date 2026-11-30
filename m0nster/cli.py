"""`m0n` - the M0NSTER command line.

Operator commands (scope confirm, approvals, sign-off, kill release, sessions,
RoE, Model Studio changes) are refused for the agent by the PreToolUse guard and,
inside the OS sandbox, by file permissions and the HMAC audit chain.
Agent commands that touch the network run inside the daemon through the gate."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit

from . import (BANNER, __version__, audit, config, db, events, models, scope, settings_gen, state)
from .paths import MDIR, PLUGIN_ROOT, TEMPLATES_DIR, Eng, find_root
from .util import C, VERDICT_COLOR, die, ensure_dir, iso, jdump, now, short_ts, truncate, write_json_atomic


class DaemonDown(RuntimeError):
    pass


# ====================================================================== plumbing
def need_eng(args) -> Eng:
    eng = find_root(getattr(args, "dir", None))
    if eng is None or not eng.exists():
        die("not inside a M0NSTER engagement (run `m0n init <dir>` first, or cd into one)")
    return eng


def caged(eng: Eng) -> bool:
    return audit._key(eng) is None


def agent_call(eng: Eng, cfg: dict, method: str, path: str, payload=None, timeout: float = 900) -> tuple[int, dict]:
    g = cfg.get("gate", {})
    attempts = [(g.get("host", "127.0.0.1"), int(g.get("http_port", 8788)))]
    px = os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    if px:
        u = urlsplit(px if "://" in px else "http://" + px)
        if u.hostname and (u.hostname, u.port or 80) not in attempts:
            attempts.append((u.hostname, u.port or 80))
    body = json.dumps(payload).encode() if payload is not None else None
    last: Exception | None = None
    for host, port in attempts:
        try:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.request(method, "http://m0nster.gate" + path, body=body,
                         headers={"Host": "m0nster.gate", "Content-Type": "application/json", "Connection": "close"})
            r = conn.getresponse()
            data = r.read()
            conn.close()
            try:
                return r.status, json.loads(data or b"{}")
            except ValueError:
                return r.status, {"raw": data[:2000].decode(errors="replace")}
        except (OSError, http.client.HTTPException) as e:
            last = e
    raise DaemonDown(str(last))


def dash_call(eng: Eng, cfg: dict, method: str, path: str, payload=None, timeout: float = 120) -> tuple[int, dict]:
    tok = config.load_secret(eng, "dashboard").get("token")
    if not tok:
        die("dashboard token unreadable - operator commands must run in your own terminal, not the agent sandbox")
    d = cfg.get("dashboard", {})
    port = int(d.get("port", 8777))
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.request(method, path, body=json.dumps(payload).encode() if payload is not None else None,
                     headers={"Authorization": f"Bearer {tok}", "X-M0N": "1", "Content-Type": "application/json",
                              "Host": f"127.0.0.1:{port}"})
        r = conn.getresponse()
        data = r.read()
        return r.status, json.loads(data or b"{}")
    except (OSError, http.client.HTTPException) as e:
        raise DaemonDown(str(e)) from e


def via_daemon(eng: Eng, cfg: dict, path: str, payload: dict, local):
    """Network operations run in the daemon (it can seal evidence). Outside the
    sandbox with the daemon down, they fall back to running in-process."""
    try:
        code, res = agent_call(eng, cfg, "POST", path, payload)
        if code >= 400:
            die(res.get("error") or json.dumps(res)[:500], 3)
        return res
    except DaemonDown:
        if caged(eng):
            die("the M0NSTER daemon is not reachable from the sandbox. Ask the operator to run `m0n up`.", 4)
        return local()


def out(args, obj, human=None) -> None:
    if getattr(args, "json", False) or human is None:
        print(jdump(obj))
    else:
        human(obj)


def kv_params(pairs: list[str]) -> dict:
    res: dict = {}
    for p in pairs or []:
        k, _, v = p.partition("=")
        try:
            val = json.loads(v)
        except ValueError:
            val = v
        cur = res
        parts = k.split(".")
        for x in parts[:-1]:
            cur = cur.setdefault(x, {})
        cur[parts[-1]] = val
    return res


def headers_list(hs: list[str] | None) -> list[list[str]]:
    outl = []
    for h in hs or []:
        if ":" in h:
            k, v = h.split(":", 1)
            outl.append([k.strip(), v.strip()])
    return outl


def print_op(op: dict, show_preview: bool = True) -> None:
    st = op.get("status")
    col = C.G if st and st < 300 else (C.Y if st and st < 500 else C.R)
    blocked = op.get("blocked") or (op.get("error") or "").startswith("BLOCKED")
    print(f"{C.BOLD}{op.get('id')}{C.X} {op.get('method', '')} {truncate(op.get('url', ''), 120)} -> "
          f"{col}{st if st is not None else op.get('error')}{C.X} {op.get('resp_len', 0)}B {op.get('elapsed_ms', 0)}ms "
          f"origin={op.get('origin')} fp={str(op.get('body_fp') or '')[:10]} {'sealed' if op.get('sealed') else 'UNSEALED'}"
          + (f" {C.R}[BLOCKED]{C.X}" if blocked else ""))
    if op.get("error") and blocked:
        print(f"  {C.R}{op['error']}{C.X}")
    if show_preview and op.get("preview"):
        print(f"{C.DIM}{op['preview'][:1500]}{C.X}")


def print_verdict(v: dict) -> None:
    col = VERDICT_COLOR.get(v.get("verdict"), "")
    print(f"{C.BOLD}{v.get('id')}{C.X} {col}{C.BOLD}{v.get('verdict')}{C.X} ({v.get('reason_code')}) "
          f"{'sealed' if v.get('sealed') else 'UNSEALED'}")
    print(f"  {v.get('reason')}")
    for leg in v.get("legs") or []:
        print(f"  · {leg.get('name'):<14} {leg.get('op')} status={leg.get('status')} len={leg.get('len')} "
              f"origin={leg.get('origin')} fp={str(leg.get('fp') or '')[:10]}")
    if v.get("ledger_id"):
        print(f"  closed ground: {v['ledger_id']}")


# ====================================================================== init / lifecycle
def free_port(host: str, start: int) -> int:
    import socket
    for p in range(start, start + 200):
        s = socket.socket()
        try:
            s.bind((host, p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    return start


def cmd_init(args) -> int:
    root = Path(args.target or ".").resolve()
    root.mkdir(parents=True, exist_ok=True)
    eng = Eng(root)
    fresh = not eng.config.exists()
    for sub in ("audit", "state", "evidence", "reports", "logs", "missions", "notes", "ca"):
        ensure_dir(eng.m / sub, 0o700 if sub in ("audit", "ca") else 0o755)
    ensure_dir(eng.secrets, 0o700)
    ensure_dir(eng.sessions, 0o700)
    cfg = config.load(eng)
    if fresh:
        cfg["created"] = now()
    cfg["name"] = args.name or cfg.get("name") or root.name
    for k in ("platform", "handle", "url"):
        if getattr(args, k, None):
            cfg["program"][k] = getattr(args, k)
    if args.program:
        cfg["program"]["name"] = args.program
    if args.plan:
        cfg["models"] = models.apply_preset(cfg.get("models", {}), args.plan)
    if args.handle and not cfg["identification"]["headers"]:
        plat = cfg["program"].get("platform", "hackerone")
        hname = {"hackerone": "X-HackerOne-Research", "bugcrowd": "X-Bugcrowd-Ninja",
                 "intigriti": "X-Intigriti-Username", "yeswehack": "X-YesWeHack-Research"}.get(plat, "X-Bug-Bounty")
        cfg["identification"]["headers"] = {hname: args.handle}
    g, dsh = cfg["gate"], cfg["dashboard"]
    if fresh:
        g["http_port"] = free_port(g["host"], int(g["http_port"]))
        g["socks_port"] = free_port(g["host"], max(int(g["socks_port"]), g["http_port"] + 1))
        dsh["port"] = free_port(dsh["host"], int(dsh["port"]))
    config.save(eng, cfg)
    audit.ensure_key(eng)
    from .web import dashboard_token
    dashboard_token(eng)
    if fresh:
        audit.append(eng, "operator", "engagement.created", {"name": cfg["name"], "version": __version__})
    written = settings_gen.write(eng, cfg)
    tpl = TEMPLATES_DIR / "engagement" / "CLAUDE.md"
    if tpl.exists() and (fresh or args.refresh or not (root / "CLAUDE.md").exists()):
        txt = tpl.read_text(encoding="utf-8").replace("{{NAME}}", cfg["name"]).replace(
            "{{PROGRAM}}", cfg["program"].get("name") or "?").replace("{{PLATFORM}}", cfg["program"].get("platform", ""))
        (root / "CLAUDE.md").write_text(txt, encoding="utf-8")
    gi = root / ".gitignore"
    lines = gi.read_text().splitlines() if gi.exists() else []
    for pat in (f"{MDIR}/secrets/", f"{MDIR}/sessions/", f"{MDIR}/ca/", f"{MDIR}/evidence/", f"{MDIR}/*.db*",
                f"{MDIR}/claude-settings.json"):
        if pat not in lines:
            lines.append(pat)
    gi.write_text("\n".join(lines) + "\n")
    if args.brief:
        text = Path(args.brief).read_text(encoding="utf-8", errors="replace")
        draft = scope.import_h1_csv(text) if args.brief.endswith(".csv") else scope.parse_brief(text, args.brief)
        scope.save_draft(eng, draft, cfg["program"].get("name", ""))
    db.connect(eng)
    print(BANNER)
    print(f"{C.G}engagement ready:{C.X} {root}")
    print(f"  cage mode      : {C.BOLD}{written['cage']}{C.X}" + ("" if written["cage"] == "sandbox" else
          f"  {C.Y}(hook mode - run `m0n doctor` to enable the OS sandbox){C.X}"))
    print(f"  gate proxy     : {g['host']}:{g['http_port']}  socks {g['socks_port']}")
    print(f"  dashboard      : http://{dsh['host']}:{dsh['port']}/   (m0n ui)")
    print(f"  model preset   : {cfg['models'].get('plan')}  (m0n models)")
    print(f"\n{C.BOLD}next{C.X}")
    print("  1. m0n scope parse <program-brief.md|scope.csv>     # draft only")
    print("  2. review .m0nster/scope.review.md, then:  m0n scope confirm   # human only")
    print("  3. m0n up && m0n ui                                    # daemon + dashboard")
    print("  4. m0n claude                                         # Claude Code on your plan, caged")
    return 0


def cmd_up(args) -> int:
    from . import daemon
    eng = need_eng(args)
    if args.foreground or args.foreground_child:
        return daemon.run_foreground(eng)
    if daemon.info(eng):
        print(daemon.status_line(eng))
        return 0
    from .hooks import ensure_daemon
    ok = ensure_daemon(eng, config.load(eng))
    print(daemon.status_line(eng) if ok else f"{C.R}daemon failed to start - see {eng.logs / 'daemon.log'}{C.X}")
    return 0 if ok else 1


def cmd_down(args) -> int:
    from . import daemon
    eng = need_eng(args)
    print("stopped" if daemon.stop(eng) else "daemon was not running")
    return 0


def cmd_ui(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    from .hooks import ensure_daemon
    from .web import dashboard_token
    if not ensure_daemon(eng, cfg):
        die("daemon not running and could not be started (m0n up --foreground to see why)")
    d = cfg["dashboard"]
    url = f"http://{'127.0.0.1' if d['host'] in ('0.0.0.0', '127.0.0.1') else d['host']}:{d['port']}/?t={dashboard_token(eng)}"
    print(f"M0NSTER dashboard: {url}")
    if not args.no_open:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
    return 0


def cmd_claude(args) -> int:
    from . import claude_bridge
    from .hooks import ensure_daemon
    eng = need_eng(args)
    cfg = config.load(eng)
    settings_gen.write(eng, cfg)
    st = claude_bridge.status(cfg)
    if not st.get("installed"):
        die(st.get("hint", "claude not found"))
    if not st.get("logged_in"):
        print(f"{C.Y}Claude Code is not logged in. Run `claude` once and /login with your Pro/Max plan.{C.X}")
    for w in st.get("warnings", []):
        print(f"{C.Y}! {w}{C.X}")
    if not ensure_daemon(eng, cfg):
        print(f"{C.Y}! gate daemon is down; the sandbox will have no network until `m0n up`.{C.X}")
    argv = claude_bridge.interactive_argv(eng, cfg, args.model, args.effort, " ".join(args.prompt) if args.prompt else None)
    argv += args.extra or []
    env = claude_bridge.session_env(eng, cfg)
    print(f"{C.DIM}$ {' '.join(argv)}{C.X}")
    os.chdir(eng.root)
    if os.name != "nt":
        os.execvpe(argv[0], argv, env)
    return subprocess.call(argv, env=env)


def cmd_status(args) -> int:
    from . import daemon, experiments, findings, ledger
    eng = need_eng(args)
    cfg = config.load(eng)
    lock = scope.load_lock(eng, cfg)
    ok, why = state.window_status(cfg)
    data = {"engagement": cfg.get("name"), "program": cfg.get("program"), "daemon": daemon.info(eng),
            "cage": settings_gen.cage_mode(cfg), "killed": state.killed(eng), "paused": state.paused(eng),
            "window": why, "autonomy": cfg.get("autonomy"), "noise": cfg.get("noise_profile"),
            "scope_lock": lock.sha256[:16] if lock else None, "verdicts": experiments.verdict_stats(eng),
            "findings": findings.stats(eng), "ledger": ledger.stats(eng),
            "approvals_pending": db.scalar(eng, "SELECT COUNT(*) FROM approvals WHERE status='pending'"),
            "models": {"preset": cfg["models"].get("plan"), "main": cfg["models"]["roles"].get("main"),
                       "pins": {k: v for k, v in cfg["models"].get("pins", {}).items() if v}}}

    def human(d):
        print(f"{C.BOLD}{C.M}M0NSTER{C.X} {d['engagement']} · {d['program'].get('name') or '?'} ({d['program'].get('platform')})")
        print("  " + daemon.status_line(eng))
        print(f"  cage={d['cage']} autonomy={d['autonomy']} noise={d['noise']} window: {d['window']}")
        if d["killed"]:
            print(f"  {C.R}{C.BOLD}KILL SWITCH ENGAGED{C.X}: {d['killed'].get('reason')}")
        if d["paused"]:
            print(f"  {C.Y}PAUSED{C.X}: {d['paused'].get('reason')}")
        print(f"  scope lock: {d['scope_lock'] or C.R + 'NOT CONFIRMED' + C.X}")
        v = d["verdicts"]
        print(f"  verdicts: {C.G}{v.get('CONFIRMED', 0)} confirmed{C.X} · {C.CY}{v.get('DISPROVEN', 0)} disproven{C.X} · "
              f"{C.Y}{v.get('UNRESOLVED', 0)} unresolved{C.X}")
        print(f"  findings: {d['findings'].get('by_status') or 'none'} · closed ground: {d['ledger'] or 'none'}")
        print(f"  approvals pending: {d['approvals_pending']} · models: preset {d['models']['preset']}, main "
              f"{d['models']['main']}, pins {d['models']['pins'] or 'none'}")
    out(args, data, human)
    return 0


def cmd_brief(args) -> int:
    from .hooks import brief
    eng = need_eng(args)
    print(brief(eng, config.load(eng)))
    return 0


def cmd_doctor(args) -> int:
    from . import doctor
    rows = doctor.run()
    out(args, rows, lambda r: print(doctor.render(r)))
    return 0


# ====================================================================== scope
def cmd_scope(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    a = args.action
    if a == "parse":
        text = Path(args.file).read_text(encoding="utf-8", errors="replace") if args.file != "-" else sys.stdin.read()
        draft = scope.import_h1_csv(text) if (args.h1csv or args.file.endswith(".csv")) else scope.parse_brief(text, args.file)
        scope.save_draft(eng, draft, cfg["program"].get("name", ""))
        print(f"{C.Y}{draft['warning']}{C.X}")
        for i, c in enumerate(draft["candidates"], 1):
            col = {"in": C.G, "out": C.R}.get(c["guess"], C.Y)
            print(f"  {i:>3}. {col}{c['guess']:<8}{C.X} {c['value']:<50} {c['type']:<9} {c['confidence']:<6} "
                  f"{'; '.join(c.get('flags', []))}")
        print(f"\nReview sheet: {eng.review}\nThen YOU run: m0n scope confirm   (the agent cannot)")
        return 0
    if a == "show":
        lock = scope.load_lock(eng, cfg)
        out(args, lock.raw if lock else None, lambda _: print(scope.summary(lock, 200)))
        return 0
    if a == "check":
        tgt = args.target or (args.file if args.file != "-" else "")
        if not tgt:
            die("usage: m0n scope check <url-or-host>")
        d = scope.decide(eng, cfg, tgt, tunnel=args.tunnel)
        out(args, d.as_dict(), lambda x: print(f"{C.G + 'ALLOW' if x['allowed'] else C.R + 'DENY'}{C.X} [{x['layer']}] "
                                                 f"{x['reason']}" + (f"  resolved={x['resolved']}" if x['resolved'] else "")))
        return 0 if d.allowed else 1
    if a == "confirm":
        if caged(eng):
            die("scope confirmation is a human decision made outside the agent sandbox")
        from .util import read_json
        draft = read_json(eng.draft, None) or {"candidates": []}
        ins = list(args.include or [])
        outs = list(args.exclude or [])
        if not ins and not outs:
            if not sys.stdin.isatty():
                die("interactive confirmation needs a terminal; or pass --in/--out explicitly with --yes")
            print(f"{C.Y}{draft.get('warning', '')}{C.X}\nFor each row answer i(n) / o(ut) / s(kip) [default = parser guess]\n")
            for c in draft.get("candidates", []):
                if c["guess"] == "exclude" and not args.all:
                    continue
                d = {"in": "i", "out": "o"}.get(c["guess"], "s")
                ans = input(f"  {c['value']:<50} guess={c['guess']:<8} flags={'; '.join(c.get('flags', [])) or '-'}  [{d}] ").strip().lower() or d
                if ans.startswith("i"):
                    ins.append(c["value"])
                elif ans.startswith("o"):
                    outs.append(c["value"])
        if not ins:
            die("refusing to lock an empty in-scope list")
        print(f"\n{C.BOLD}IN SCOPE{C.X} ({len(ins)}):\n  " + "\n  ".join(ins))
        print(f"{C.BOLD}OUT OF SCOPE{C.X} ({len(outs)}):\n  " + ("\n  ".join(outs) or "-"))
        if not args.yes:
            if input("\nI checked every row against the live program page. Lock it? [y/N] ").strip().lower() != "y":
                print("not locked")
                return 1
        body = scope.confirm(eng, cfg, ins, outs, args.by or os.environ.get("USER", "operator"), args.allow_private,
                             str(eng.draft))
        settings_gen.write(eng, config.load(eng))
        print(f"{C.G}scope locked{C.X} sha256={body['sha256'][:16]} ({len(ins)} in / {len(outs)} out)")
        return 0
    if a == "critical":
        cfg.setdefault("critical_assets", []).append({"pattern": args.pattern, "policy": args.policy})
        config.save(eng, cfg)
        print(f"critical asset {args.pattern}: {args.policy}")
        return 0
    return 2


def cmd_window(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    if args.action == "set":
        cfg["window"] = {"start": args.start or "", "end": args.end or "", "tz": args.tz or "UTC"}
        config.save(eng, cfg)
        audit.append(eng, "operator", "window.set", cfg["window"])
    ok, why = state.window_status(cfg)
    print(f"window {cfg['window']} -> {why}")
    return 0


def cmd_simple_setting(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    if args.cmd == "autonomy":
        if args.level not in config.AUTONOMY:
            die(f"levels: {', '.join(config.AUTONOMY)}")
        cfg["autonomy"] = args.level
        msg = f"autonomy {args.level}: {config.AUTONOMY[args.level]}"
    else:
        if args.level not in config.NOISE_PROFILES:
            die(f"profiles: {', '.join(config.NOISE_PROFILES)}")
        cfg["noise_profile"] = args.level
        msg = f"noise profile {args.level}: {config.NOISE_PROFILES[args.level]}"
    config.save(eng, cfg)
    audit.append(eng, "operator", f"{args.cmd}.set", {"value": args.level})
    events.emit(eng, f"{args.cmd}.set", msg, actor="operator")
    print(msg)
    return 0


def cmd_kill(args) -> int:
    eng = need_eng(args)
    c = args.cmd
    if c == "kill":
        state.engage_kill(eng, "operator", " ".join(args.reason) or "operator kill switch")
        print(f"{C.R}{C.BOLD}KILL SWITCH ENGAGED{C.X} - the gate refuses all traffic. `m0n release` to lift it.")
    elif c == "release":
        state.release_kill(eng, "operator")
        print("kill switch released")
    elif c == "pause":
        state.set_pause(eng, "operator", " ".join(args.reason) or "paused")
        print("paused")
    elif c == "resume":
        state.resume(eng, "operator")
        print("resumed")
    return 0


# ====================================================================== sessions / markers
def cmd_session(args) -> int:
    from . import vault
    eng = need_eng(args)
    a = args.action
    if a == "add":
        hdrs = dict(h.split(":", 1) for h in (args.header or []) if ":" in h)
        hdrs = {k.strip(): v.strip() for k, v in hdrs.items()}
        vault.save(eng, args.name, headers=hdrs or None, cookie_header=args.cookie, bearer=args.bearer,
                   role=args.role or "", tenant=args.tenant or "", note=args.note or "")
        audit.append(eng, "operator", "session.saved", {"name": args.name})
        print(jdump(vault.describe(eng, args.name)))
    elif a == "import":
        print(jdump(vault.import_storage_state(eng, args.name, args.file, args.role or "", args.tenant or "")))
    elif a == "capture":
        from . import browser
        print(jdump(browser.capture_session(eng, args.name, args.login, args.role or "", args.tenant or "")))
    elif a == "list":
        rows = [{**s, **vault.describe(eng, s["name"])} for s in vault.names(eng)]
        out(args, rows, lambda r: [print(f"  {x['name']:<16} role={x.get('role') or '-':<10} tenant={x.get('tenant') or '-':<10} "
                                         f"{x.get('summary', '')}") for x in r] or print("  (no sessions)"))
    elif a == "delete":
        p = vault.path(eng, args.name)
        if p.exists():
            p.unlink()
        print(f"deleted {args.name}")
    return 0


def cmd_marker(args) -> int:
    import secrets as _s
    eng = need_eng(args)
    if args.action == "new":
        val = f"m0n{_s.token_hex(6)}"
        mid = f"MK-{_s.token_hex(3)}"
        db.insert(eng, "markers", {"id": mid, "ts": now(), "value": val, "kind": args.kind or "canary",
                                   "owner": args.owner or "", "note": args.note or ""})
        out(args, {"id": mid, "value": val}, lambda d: print(f"{d['id']} {C.BOLD}{d['value']}{C.X}  (plant it, then cite it as "
                                                             "--pos-marker / --prot-marker)"))
    else:
        rows = db.all_(eng, "SELECT * FROM markers ORDER BY ts DESC LIMIT 200")
        out(args, rows, lambda r: [print(f"  {x['id']} {x['value']} {x['kind']} owner={x['owner']} {x['note']}") for x in r])
    return 0


# ====================================================================== probe / replay / ops
def cmd_probe(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    payload = {"method": args.method, "url": args.url, "headers": headers_list(args.header), "body": args.data,
               "session": args.session, "follow": args.follow, "label": args.label or "", "round": args.round,
               "preview": args.preview}

    def local():
        from . import gate
        g = gate.get_gate(eng, actor="agent")
        r = g.probe(args.method, args.url, [tuple(h) for h in payload["headers"]],
                    args.data.encode() if args.data else None, session=args.session, follow=args.follow,
                    label=args.label or "", round_id=args.round)
        return {"op": gate.summarize(r["op"], args.preview), "hops": r["hops"]}

    res = via_daemon(eng, cfg, "/api/probe", payload, local)
    if args.json:
        print(jdump(res))
    else:
        for h in res.get("chain") or []:
            print_op(h, False)
        print_op(res["op"])
    return 0 if not res["op"].get("blocked") else 3


def cmd_replay(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    payload = {"op": args.op, "session": (None if args.no_session else (args.session or "__same__")),
               "strip_session": args.no_session, "set_headers": headers_list(args.header), "drop_headers": args.drop,
               "url": args.url, "method": args.method, "body": args.data, "label": args.label or ""}

    def local():
        from . import evidence, gate
        r = evidence.replay(eng, args.op, session=payload["session"], strip_session=args.no_session,
                            set_headers=[tuple(h) for h in payload["set_headers"]], drop_headers=args.drop, url=args.url,
                            method=args.method, body=args.data.encode() if args.data else None)
        return {"op": gate.summarize(r["op"], 1500), "hops": r["hops"]}

    res = via_daemon(eng, cfg, "/api/replay", payload, local)
    out(args, res, lambda r: print_op(r["op"]))
    return 0


def cmd_ops(args) -> int:
    from . import evidence
    eng = need_eng(args)
    rows = evidence.search(eng, args.q or "", args.host or "", args.status, args.method or "", "", args.limit)
    out(args, rows, lambda r: [print(f"  {x['id']} {short_ts(x['ts'])} {x['source']:<6} {x['method']:<6} {x['status'] or '-':<4} "
                                     f"{truncate(x['url'], 90)} {x.get('label') or ''}") for x in r])
    return 0


def cmd_op(args) -> int:
    from . import evidence
    eng = need_eng(args)
    o = evidence.get(eng, args.op, with_bodies=args.body, max_chars=args.max)
    if not o:
        die(f"no op {args.op}")
    print(jdump(o))
    return 0


def cmd_diff(args) -> int:
    from . import evidence
    eng = need_eng(args)
    print(jdump(evidence.diff(eng, args.a, args.b)))
    return 0


# ====================================================================== experiments / verdicts
def _run_exp(args, eng: Eng, kind: str, params: dict) -> int:
    from . import experiments
    cfg = config.load(eng)
    params.setdefault("agent", os.environ.get("CLAUDE_AGENT_NAME") or "agent")

    res = via_daemon(eng, cfg, "/api/exp", {"kind": kind, "params": params},
                     lambda: experiments.run(eng, kind, params))
    out(args, res, print_verdict)
    return {"CONFIRMED": 0, "DISPROVEN": 10, "UNRESOLVED": 11}.get(res.get("verdict"), 1)


def cmd_exp(args) -> int:
    eng = need_eng(args)
    if args.kind in ("list", "kinds"):
        from . import experiments
        for k, v in experiments.KINDS.items():
            print(f"  {C.BOLD}{k:<16}{C.X} {v}")
        return 0
    params = {}
    if args.spec:
        params = json.loads(Path(args.spec).read_text()) if os.path.exists(args.spec) else json.loads(args.spec)
    params.update(kv_params(args.param))
    for k in ("thesis", "url", "method", "session", "marker", "round"):
        v = getattr(args, k, None)
        if v:
            params["round_id" if k == "round" else k] = v
    if args.header:
        params["headers"] = headers_list(args.header)
    if args.data:
        params["body"] = args.data
    return _run_exp(args, eng, args.kind, params)


def cmd_triad(args) -> int:
    eng = need_eng(args)

    def leg(url, sess):
        return {"method": args.method, "url": url, "headers": headers_list(args.header), "body": args.data,
                "session": sess}
    p = {"thesis": args.thesis, "pos_marker": args.pos_marker, "prot_marker": args.prot_marker,
         "positive": leg(args.pos, args.pos_session or args.session), "negative": leg(args.neg, args.neg_session or args.session),
         "test": leg(args.test, args.test_session or args.session), "bug_class": args.bug_class, "round_id": args.round}
    if args.verify:
        p["verify"] = {"method": "GET", "url": args.verify, "session": args.verify_session or args.session,
                       "expect": args.expect}
    return _run_exp(args, eng, "triad", p)


def cmd_verdicts(args) -> int:
    from . import experiments
    eng = need_eng(args)
    if args.id:
        v = experiments.get_verdict(eng, args.id)
        if not v:
            die(f"no verdict {args.id}")
        out(args, v, print_verdict)
        return 0
    rows = experiments.list_verdicts(eng, args.kind or "", args.verdict or "", args.limit)
    out(args, rows, lambda r: [print(f"  {x['id']} {VERDICT_COLOR.get(x['verdict'], '')}{x['verdict']:<10}{C.X} {x['kind']:<14} "
                                     f"{truncate(x['target'], 70)}  {x['reason_code']}") for x in r])
    return 0


# ====================================================================== noise / ledger / findings
def cmd_noise(args) -> int:
    from . import noise
    if args.action == "check":
        m = noise.check(args.title, args.description or "")
        out(args, m, lambda r: [print(f"  {C.Y}{x['id']}{C.X} [{x['group']}] {x['title']} -> {x['outcome']}\n"
                                      f"     triager: {x['argument']}\n     answer it with: {x['answer']}") for x in r]
            or print(f"  {C.G}no closure class matched{C.X}"))
        return 1 if m else 0
    groups = noise.groups()
    out(args, noise.CATALOG, lambda r: [print(f"  {g}: {n}") for g, n in groups.items()])
    return 0


def cmd_ledger(args) -> int:
    from . import ledger
    eng = need_eng(args)
    a = args.action or "list"
    if a == "list":
        rows = ledger.list_(eng, args.bug_class or "", args.target or "", args.verdict or "")
        out(args, rows, lambda r: [print(f"  {x['id']} {x['verdict']:<10} {x['bug_class']:<16} {truncate(x['target'], 60)}"
                                         f"  reopen-if: {truncate(x.get('reopen_if') or '-', 60)}") for x in r])
    elif a == "check":
        rows = ledger.check(eng, args.bug_class, args.target)
        out(args, rows, lambda r: [print(f"  {C.CY}closed{C.X} {x['id']} {x['verdict']} under {x.get('conditions')}") for x in r]
            or print(f"  {C.G}no closed ground for {args.bug_class} @ {args.target}{C.X}"))
    elif a == "add":
        lid = ledger.add(eng, bug_class=args.bug_class, target=args.target, thesis=args.thesis or "", verdict=args.verdict or "DISPROVEN",
                         conditions=kv_params(args.cond), method=args.method or "", reopen_if=args.reopen_if or "",
                         verdict_ids=args.verdict_id or [])
        print(lid)
    elif a == "reopen":
        print("reopened" if ledger.reopen(eng, args.id, args.because or "conditions changed", "agent") else "not found")
    elif a == "candidates":
        out(args, ledger.reopen_candidates(eng), lambda r: [print(f"  {x['id']} {x.get('why')}") for x in r])
    return 0


def cmd_finding(args) -> int:
    from . import findings
    eng = need_eng(args)
    a = args.action
    if a == "new":
        f = findings.create(eng, title=args.title, bug_class=args.bug_class, target=args.target, endpoint=args.endpoint or "",
                            parameter=args.param or "", summary=args.summary or "", verdict_ids=args.verdict or [],
                            op_ids=args.op or [], severity=args.severity or "", agent=os.environ.get("CLAUDE_AGENT_NAME", ""),
                            force=args.force)
        out(args, f, lambda x: print(f"{x['id']} [{x['status']}] {x['title']}" + (f"  {C.Y}noise: {[n['id'] for n in x.get('noise') or []]}{C.X}"
                                                                               if x.get("noise") else "")))
    elif a == "list":
        rows = findings.list_(eng, args.status or args.id or "")
        out(args, rows, lambda r: [print(f"  {x['id']} {x['status']:<11} {x.get('severity') or '-':<8} {x.get('cvss_score') or '':<4} "
                                         f"{truncate(x['title'], 80)}") for x in r])
    elif a == "show":
        print(jdump(findings.get(eng, args.id)))
    elif a == "update":
        fields = kv_params(args.set)
        print(jdump(findings.update(eng, args.id, by=os.environ.get("CLAUDE_AGENT_NAME", "agent"), **fields)))
    elif a == "gate":
        g = findings.gate_check(eng, args.id)
        out(args, g, lambda x: [print(f"  {C.G + 'PASS' if x['pass'] else C.R + 'BLOCKED'}{C.X}")] +
            [print(f"   - {b}") for b in x.get("blocking", [])] + [print(f"   ~ {w}") for w in x.get("warnings", [])])
    elif a == "status":
        print(jdump(findings.set_status(eng, args.id, args.status, os.environ.get("CLAUDE_AGENT_NAME", "agent"), args.note or "")))
    elif a == "signoff":
        print(jdump(findings.signoff(eng, args.id, args.by or os.environ.get("USER", "operator"), args.note or "", args.override)))
    elif a == "dup-check":
        out(args, findings.dup_check(eng, args.bug_class, args.target, args.endpoint or "", args.param or ""),
            lambda r: [print(f"  possible duplicate: {x['id']} {x['title']} [{x['status']}]") for x in r] or print("  no duplicates"))
    elif a == "retest":
        print(jdump(findings.add_retest(eng, args.id, args.result, args.verdict_id or "", args.note or "")))
    return 0


def cmd_report(args) -> int:
    from . import report
    eng = need_eng(args)
    cfg = config.load(eng)
    plat = args.platform or cfg["program"].get("platform", "hackerone")
    if args.what == "engagement":
        content, name = report.engagement_md(eng), "engagement-report.md"
    elif args.what == "sarif":
        content, name = json.dumps(report.sarif(eng), indent=1), "m0nster.sarif"
    else:
        if args.format == "html":
            content, name = report.finding_html(eng, args.what, plat), f"{args.what}-{plat}.html"
        elif args.format == "json":
            content, name = json.dumps(report.finding_json(eng, args.what), indent=1), f"{args.what}.json"
        else:
            content, name = report.finding_md(eng, args.what, plat), f"{args.what}-{plat}.md"
    path = report.write(eng, args.out or name, content)
    if args.print:
        print(content)
    print(f"{C.G}written{C.X} {path}  (M0NSTER never submits: you review, sign off and submit yourself)")
    return 0


def cmd_round(args) -> int:
    from .util import new_id
    eng = need_eng(args)
    if args.action == "start":
        rid = new_id("R", 3)
        db.insert(eng, "rounds", {"id": rid, "ts": now(), "specialist": args.specialist or "", "thesis": args.thesis or "",
                                  "target": args.target or "", "status": "open", "agent": os.environ.get("CLAUDE_AGENT_NAME", "")})
        events.emit(eng, "round.start", f"{rid} {args.specialist}: {truncate(args.thesis or '', 120)}", actor=args.specialist or "agent")
        print(rid)
    else:
        db.update(eng, "rounds", "id", args.id, {"ended": now(), "status": "closed", "outcome": args.outcome or "",
                                                 "notes": args.notes or ""})
        events.emit(eng, "round.end", f"{args.id} closed: {truncate(args.outcome or '', 120)}", actor="agent")
        print(f"{args.id} closed")
    return 0


# ====================================================================== recon / graph / run / oob
def cmd_recon(args) -> int:
    from . import recon
    eng = need_eng(args)
    cfg = config.load(eng)
    params = {"domain": args.domain, "hosts": args.hosts or [], "urls": args.urls or [], "url": args.url,
              "depth": args.depth, "tags": args.tags}
    params = {k: v for k, v in params.items() if v}
    payload = {"step": args.step, "params": params, "wait": args.wait}
    res = via_daemon(eng, cfg, "/api/recon", payload, lambda: recon.run_step(eng, args.step, params))
    if res.get("id") and res.get("status") == "running":
        print(f"recon job {res['id']} running in the daemon - `m0n job {res['id']}` (or add --wait)")
        return 0
    print(jdump(res))
    return 0


def cmd_job(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    code, res = agent_call(eng, cfg, "GET", f"/api/jobs/{args.id}" if args.id else "/api/jobs")
    print(jdump(res))
    return 0 if code < 400 else 1


def cmd_graph(args) -> int:
    from . import graph
    eng = need_eng(args)
    if args.cmd == "rank":
        out(args, graph.rank(eng, args.limit), lambda r: [print(f"  {x['score']:>5}  {x['kind']:<10} {x['value']}") for x in r])
    elif args.cmd == "coverage":
        print(jdump(graph.coverage(eng)))
    elif args.cmd == "import":
        print(jdump(graph.import_output(eng, args.tool, Path(args.file).read_text(errors="replace"))))
    else:
        out(args, graph.assets(eng, args.kind or "", args.q or "", None, args.limit),
            lambda r: [print(f"  {x['kind']:<11} {'in ' if x['in_scope'] else 'OUT'} {x['value']}") for x in r])
    return 0


def cmd_run(args) -> int:
    from . import runner
    eng = need_eng(args)
    argv = list(args.argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    return runner.run(eng, argv, timeout=args.timeout, quiet=args.quiet)


def cmd_oob(args) -> int:
    from . import oob
    eng = need_eng(args)
    cfg = config.load(eng)
    if args.action == "status":
        print(jdump(oob.status(eng)))
        return 0
    if args.action == "new":
        code, res = agent_call(eng, cfg, "POST", "/api/oob/new", {"purpose": args.purpose or ""})
    else:
        code, res = agent_call(eng, cfg, "GET", f"/api/oob/{args.token}?wait={args.wait}")
    print(jdump(res))
    return 0 if code < 400 else 1


# ====================================================================== approvals / hints / missions
def cmd_approvals(args) -> int:
    eng = need_eng(args)
    if args.cmd in ("approve", "deny"):
        ok = state.decide(eng, args.id, args.cmd == "approve", os.environ.get("USER", "operator"))
        print(f"{args.id}: {'ALLOWED' if args.cmd == 'approve' else 'DENIED'}" if ok else f"{args.id} is not pending")
        return 0 if ok else 1
    rows = db.all_(eng, "SELECT id, ts, tool, summary, reason, risk, status FROM approvals ORDER BY ts DESC LIMIT 50")
    out(args, rows, lambda r: [print(f"  {x['id']} {x['status']:<8} [{x['risk']}] {truncate(x['summary'], 90)}\n      {x['reason']}")
                               for x in r] or print("  no approvals"))
    return 0


def cmd_hint(args) -> int:
    eng = need_eng(args)
    hid = state.add_hint(eng, " ".join(args.text), os.environ.get("USER", "operator"))
    print(f"hint #{hid} queued for the next tool call / prompt")
    return 0


def cmd_mission(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    try:
        if args.action == "start":
            code, res = dash_call(eng, cfg, "POST", "/api/missions", {
                "kind": args.kind, "prompt": " ".join(args.prompt) if args.prompt else "", "model": args.model,
                "effort": args.effort, "agent": args.agent, "max_turns": args.max_turns, "budget": args.budget,
                "permission_mode": args.permission_mode})
        elif args.action == "list":
            code, res = dash_call(eng, cfg, "GET", "/api/missions")
            if code < 400 and not args.json:
                for m in res["missions"]:
                    print(f"  {m['id']} {m['status']:<8} {'LIVE' if m['alive'] else '    '} {m['model']:<20} {m['kind']:<8} "
                          f"{truncate(m.get('prompt'), 70)}")
                return 0
        elif args.action == "log":
            code, res = dash_call(eng, cfg, "GET", f"/api/missions/{args.id}/log?after={args.after}")
            if code < 400 and not args.json:
                for line in res["lines"]:
                    print(_mission_line(line))
                return 0
        elif args.action in ("say", "model", "stop", "interrupt"):
            body = {"text": " ".join(args.rest)} if args.action == "say" else {"model": args.rest[0] if args.rest else ""}
            code, res = dash_call(eng, cfg, "POST", f"/api/missions/{args.id}/{args.action}", body)
        else:
            return 2
    except DaemonDown:
        die("daemon not running (m0n up)")
    print(jdump(res))
    return 0 if code < 400 else 1


def _mission_line(o: dict) -> str:
    t = o.get("type")
    if t == "assistant":
        parts = []
        for c in (o.get("message") or {}).get("content") or []:
            if c.get("type") == "text":
                parts.append(c["text"])
            elif c.get("type") == "tool_use":
                parts.append(f"{C.CY}⚙ {c.get('name')} {truncate(json.dumps(c.get('input')), 160)}{C.X}")
        return ("  " if o.get("parent_tool_use_id") else "") + "\n".join(parts)
    if t == "result":
        return f"{C.G}■ result ({o.get('subtype')}, {o.get('num_turns')} turns){C.X} {truncate(str(o.get('result')), 400)}"
    if t and t.startswith("m0nster/"):
        return f"{C.M}» {t[8:]} {o.get('text') or o.get('to') or ''}{C.X}"
    return f"{C.DIM}{t} {o.get('subtype') or ''}{C.X}"


# ====================================================================== Model Studio (CLI)
def cmd_models(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    mc = cfg.setdefault("models", models.default_models())
    a = args.action or "show"
    rest = args.rest or []

    def save(op: str, detail: str):
        config.save(eng, cfg)
        w = settings_gen.write(eng, cfg)
        audit.append(eng, os.environ.get("USER", "operator"), "models.changed", {"op": op, "detail": detail})
        events.emit(eng, "models.changed", f"Model Studio (CLI): {op} {detail}", actor="operator")
        print(f"{C.G}saved{C.X} - new Claude sessions and subagents use it now; running sessions: `m0n models live <model>`"
              + (f"\n  exact-model agent overrides: {', '.join(w['agent_overrides'])}" if w["agent_overrides"] else ""))

    if a == "show":
        rt = models.route_table(mc)

        def human(_):
            print(f"{C.BOLD}{C.M}Model Studio{C.X}  preset={mc.get('plan')}  parallel={mc.get('parallel')}  "
                  f"fallback={','.join(mc.get('fallback') or []) or '-'}  switch-on-flag={mc.get('switch_on_flag')}")
            pins = {k: v for k, v in mc.get("pins", {}).items() if v}
            print(f"  alias pins : {', '.join(f'{k} -> {v} ({models.label(v)})' for k, v in pins.items()) or 'none (aliases track latest)'}")
            lg = mc.get("limit_guard", {})
            print(f"  limit guard: {'on' if lg.get('enabled') else 'off'} at {lg.get('warn_at')} -> {lg.get('downshift_to')}")
            print(f"  {C.BOLD}roles{C.X}")
            for r in models.ROLES:
                m = mc.get("roles", {}).get(r, "inherit")
                print(f"    {r:<10} {m:<20} {models.label(m):<22} effort={mc.get('effort', {}).get(r, '-')}")
            if mc.get("agents"):
                print(f"  {C.BOLD}per-agent overrides{C.X}")
                for ag, m in mc["agents"].items():
                    print(f"    {ag:<24} {m}  ({models.label(m)})")
            print(f"  {C.BOLD}routing{C.X} (what the commander invokes)")
            for ag, r in rt["agents"].items():
                print(f"    {ag:<24} invoke={r['invoke']:<30} model={r['model'] or r['exact'] or 'inherit'}  effort={r['effort']}")
        out(args, {"config": mc, "routes": rt}, human)
        return 0
    if a == "list":
        reg = models.registry()
        out(args, reg, lambda r: ([print(f"  {x['id']:<12} {x['label']:<26} {x['notes']}") for x in r["aliases"]],
                                  [print(f"  {x['id']:<20} {x['label']}") for x in r["models"]]))
        return 0
    if a == "presets":
        for k, p in models.PRESETS.items():
            print(f"  {C.BOLD}{k:<8}{C.X} {p['label'] + ' (' + p.get('price', '') + ')':<30} {p['blurb']}")
        return 0
    if a == "route":
        print(jdump(models.route_table(mc)))
        return 0
    if a == "history":
        out(args, mc.get("history", []), lambda r: [print(f"  {iso(x['ts'])} {x['scope']:<7} {x['target']:<16} {x['from']} -> {x['to']} "
                                                          f"({x['by']})") for x in reversed(r)])
        return 0
    if a == "preset":
        plan = rest[0] if rest else die("usage: m0n models preset pro|max5|max20|economy")
        cfg["models"] = mc = models.apply_preset(mc, plan)
        models.record_switch(mc, "preset", plan, "", plan)
        save("preset", plan)
        return 0
    if a in ("set", "unset"):
        if len(rest) < (1 if a == "unset" else 2):
            die("usage: m0n models set <role|agent> <model>   e.g. m0n models set main claude-opus-5")
        who, model = rest[0], (rest[1] if a == "set" else "")
        if model and not models.valid_model(model):
            die(f"invalid model id {model!r}")
        if who in models.ROLES:
            old = mc["roles"].get(who, "")
            mc["roles"][who] = model or "inherit"
            models.record_switch(mc, "role", who, old, mc["roles"][who])
        elif who in models.AGENT_ROLES:
            old = mc.setdefault("agents", {}).get(who, "")
            if model:
                mc["agents"][who] = model
            else:
                mc["agents"].pop(who, None)
            models.record_switch(mc, "agent", who, old, model or "(role default)")
        else:
            die(f"unknown role/agent {who!r}. roles: {', '.join(models.ROLES)}")
        save(a, f"{who}={model or 'default'}")
        if args.live and who == "main" and model:
            _live(eng, cfg, model, "all")
        return 0
    if a in ("pin", "unpin"):
        alias = rest[0] if rest else die("usage: m0n models pin <opus|sonnet|haiku|fable> <model-id>")
        if alias not in models.PIN_ENV:
            die(f"pin an alias: {', '.join(models.PIN_ENV)}")
        model = rest[1] if a == "pin" and len(rest) > 1 else ""
        if a == "pin" and not models.valid_model(model):
            die("usage: m0n models pin opus claude-opus-5")
        old = mc["pins"].get(alias, "")
        mc["pins"][alias] = model
        models.record_switch(mc, "pin", alias, old, model or "(latest)")
        save(a, f"{alias}->{model or 'latest'}")
        print(f"  '{alias}' now resolves to {model or 'the latest ' + alias} via {models.PIN_ENV[alias]}")
        return 0
    if a == "effort":
        if len(rest) < 2 or rest[1] not in models.EFFORTS:
            die(f"usage: m0n models effort <role> <{'|'.join(models.EFFORTS)}>")
        mc.setdefault("effort", {})[rest[0]] = rest[1]
        save("effort", f"{rest[0]}={rest[1]}")
        return 0
    if a == "fallback":
        fb = [m for m in ",".join(rest).split(",") if m][:3]
        mc["fallback"] = fb
        save("fallback", ",".join(fb) or "none")
        return 0
    if a == "parallel":
        mc["parallel"] = max(1, min(8, int(rest[0]) if rest else 1))
        save("parallel", str(mc["parallel"]))
        return 0
    if a == "missions":
        mc["max_missions"] = max(1, min(6, int(rest[0]) if rest else 2))
        save("max_missions", str(mc["max_missions"]))
        return 0
    if a == "flag":
        mc["switch_on_flag"] = (rest[0].lower() in ("on", "true", "1", "yes")) if rest else True
        save("flag", str(mc["switch_on_flag"]))
        return 0
    if a == "guard":
        lg = mc.setdefault("limit_guard", {})
        if rest:
            lg["enabled"] = rest[0].lower() in ("on", "true", "1", "yes")
        if args.at is not None:
            lg["warn_at"] = args.at
        if args.to:
            lg["downshift_to"] = args.to
        save("limit_guard", json.dumps(lg))
        return 0
    if a == "live":
        model = rest[0] if rest else die("usage: m0n models live <model> [--target all|mission:ID|terminal:ID]")
        _live(eng, cfg, model, args.target)
        return 0
    die(f"unknown models action {a}")
    return 2


def _live(eng: Eng, cfg: dict, model: str, target: str) -> None:
    try:
        code, res = dash_call(eng, cfg, "POST", "/api/models/live", {"model": model, "target": target})
    except DaemonDown:
        print(f"{C.Y}daemon not running: no live sessions to switch. In your own interactive `claude`, type: /model {model}{C.X}")
        return
    for r in res.get("results", []):
        print(f"  {r.get('id')}: {'switched ' + str(r.get('from')) + ' -> ' + str(r.get('to')) if r.get('ok') else 'FAILED ' + str(r.get('error'))}")
    if not res.get("results"):
        print(f"  no running missions/terminals. In an interactive `claude` session, type: /model {model}")


# ====================================================================== audit / compliance / misc
def cmd_audit(args) -> int:
    eng = need_eng(args)
    if args.action == "verify":
        v = audit.verify(eng)
        from . import evidence
        ev = evidence.verify(eng) if args.evidence else None
        out(args, {"audit": v, "evidence": ev}, lambda d: print(
            (f"{C.G}audit chain intact{C.X} ({d['audit']['count']} records, head {str(d['audit'].get('head'))[:16]})"
             if d["audit"]["ok"] else f"{C.R}AUDIT CHAIN BROKEN{C.X}: {d['audit']}") +
            (f"\nevidence: {d['evidence']}" if d["evidence"] else "")))
        return 0 if v["ok"] else 1
    rows = audit.tail(eng, args.n)
    out(args, rows, lambda r: [print(f"  #{x.get('seq')} {iso(x.get('ts'))} {x.get('actor'):<10} {x.get('action'):<20} "
                                     f"{truncate(json.dumps(x.get('data')), 100)}") for x in r])
    return 0


def cmd_apts(args) -> int:
    from . import apts
    eng = need_eng(args)
    if args.md:
        print(apts.markdown(eng))
        return 0
    a = apts.assess(eng)
    out(args, a, lambda d: ([print(f"  {r['id']:<13} {({'pass': C.G, 'warn': C.Y, 'fail': C.R}.get(r['status'], C.DIM))}{r['status']:<6}{C.X} "
                                   f"{truncate(r['title'], 60):<60} {C.DIM}{r['detail']}{C.X}") for r in d["rows"]],
                            print(f"\n  {d['tally']}  ({d['note']})")))
    return 0


def cmd_notify(args) -> int:
    from . import notify
    eng = need_eng(args)
    if args.action == "test":
        print(notify.send(eng, "test", "Test notification", "M0NSTER can reach you here.") or "no channel configured")
        return 0
    sec = config.load_secret(eng, "notify")
    for k in ("discord_webhook", "slack_webhook", "telegram_bot_token", "telegram_chat_id", "webhook_url"):
        v = getattr(args, k, None)
        if v is not None:
            sec[k] = v
    config.save_secret(eng, "notify", sec)
    print("channels: " + ", ".join(k for k, v in sec.items() if v))
    return 0


def cmd_config(args) -> int:
    eng = need_eng(args)
    cfg = config.load(eng)
    if args.action == "get":
        print(jdump(config.get(cfg, args.path) if args.path else cfg))
        return 0
    if args.path.startswith(("models", "scope_lock_sha256")):
        die("use `m0n models ...` / `m0n scope confirm` for those keys")
    config.set_path(cfg, args.path, config.coerce(args.value))
    config.save(eng, cfg)
    settings_gen.write(eng, cfg)
    audit.append(eng, "operator", "config.set", {"path": args.path, "value": args.value})
    print(f"{args.path} = {config.get(cfg, args.path)!r}")
    return 0


def cmd_cvss(args) -> int:
    from . import cvss
    v = args.vector
    if v.startswith("CVSS:4"):
        print(jdump({"score": cvss.score4(v), "valid": cvss.validate4(v)}))
    else:
        s, sev = cvss.score31(v)
        print(f"{s} {sev}")
    return 0


def cmd_knowledge(args) -> int:
    from .paths import KNOWLEDGE_DIR
    if not args.name:
        for f in sorted(KNOWLEDGE_DIR.glob("*")):
            print(f"  {f.name}")
        return 0
    p = KNOWLEDGE_DIR / args.name
    if not p.exists():
        p = KNOWLEDGE_DIR / (args.name + ".json")
    print(p.read_text(encoding="utf-8"))
    return 0


def cmd_export(args) -> int:
    import zipfile
    eng = need_eng(args)
    dest = Path(args.out or f"{eng.root.name}-m0nster-export-{int(now())}.zip").resolve()
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for sub in ("reports", "audit", "notes"):
            for f in (eng.m / sub).rglob("*"):
                if f.is_file():
                    z.write(f, f"{sub}/{f.relative_to(eng.m / sub)}")
        if eng.lock.exists():
            z.write(eng.lock, "scope.lock.json")
        from . import evidence
        z.writestr("evidence.har", json.dumps(evidence.to_har(eng), indent=1))
        from . import report
        z.writestr("engagement-report.md", report.engagement_md(eng))
    print(f"exported {dest} (no secrets, sessions or CA keys)")
    return 0


def cmd_hook(args) -> int:
    from . import hooks
    return hooks.main([args.event])


def cmd_mcp(args) -> int:
    from . import mcp_server
    return mcp_server.main()


def cmd_version(args) -> int:
    print(f"M0NSTER {__version__} · author Nipun Dilshan Senevirathne · plugin {PLUGIN_ROOT}")
    return 0


# ====================================================================== parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="m0n", description="M0NSTER - the caged AI bug-hunting toolkit for Claude Code")
    p.add_argument("--dir", help="engagement directory (default: discover from cwd)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sp = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_, aliases=()):
        x = sp.add_parser(name, help=help_, aliases=list(aliases))
        x.set_defaults(fn=fn)
        x.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        return x

    x = add("init", cmd_init, "create an engagement workspace")
    x.add_argument("target", nargs="?")
    x.add_argument("--name")
    x.add_argument("--program")
    x.add_argument("--platform", choices=["hackerone", "bugcrowd", "intigriti", "yeswehack", "generic"])
    x.add_argument("--handle", help="your platform username (adds the identification header)")
    x.add_argument("--url")
    x.add_argument("--plan", choices=list(models.PRESETS), help="model preset for your Claude plan")
    x.add_argument("--brief", help="program brief / scope CSV to draft from")
    x.add_argument("--refresh", action="store_true", help="rewrite CLAUDE.md from the template")

    x = add("up", cmd_up, "start the engagement daemon (gate proxy + dashboard)")
    x.add_argument("--foreground", action="store_true")
    x.add_argument("--foreground-child", action="store_true", help=argparse.SUPPRESS)
    add("down", cmd_down, "stop the daemon")
    x = add("ui", cmd_ui, "open the dashboard")
    x.add_argument("--no-open", action="store_true")
    x = add("claude", cmd_claude, "launch Claude Code (your plan) inside the cage")
    x.add_argument("--model")
    x.add_argument("--effort", choices=models.EFFORTS)
    x.add_argument("prompt", nargs="*")
    x.add_argument("--extra", nargs=argparse.REMAINDER, help="extra claude CLI args")
    add("status", cmd_status, "engagement status")
    add("brief", cmd_brief, "print the agent brief")
    add("doctor", cmd_doctor, "check this machine")
    add("version", cmd_version, "version")

    x = add("scope", cmd_scope, "scope lock: parse | show | check | confirm | critical")
    x.add_argument("action", choices=["parse", "show", "check", "confirm", "critical"])
    x.add_argument("file", nargs="?", default="-")
    x.add_argument("--h1csv", action="store_true")
    x.add_argument("--target")
    x.add_argument("--tunnel", action="store_true")
    x.add_argument("--in", dest="include", action="append")
    x.add_argument("--out", dest="exclude", action="append")
    x.add_argument("--allow-private", action="store_true")
    x.add_argument("--all", action="store_true")
    x.add_argument("--yes", action="store_true")
    x.add_argument("--by")
    x.add_argument("--pattern")
    x.add_argument("--policy", choices=["read-only", "no-test"], default="read-only")
    x = add("check", lambda a: cmd_scope(argparse.Namespace(**{**vars(a), "action": "check", "tunnel": False})),
            "is this target allowed? (scope decision)")
    x.add_argument("target")

    x = add("window", cmd_window, "engagement time window")
    x.add_argument("action", choices=["show", "set"], nargs="?", default="show")
    x.add_argument("--start")
    x.add_argument("--end")
    x.add_argument("--tz")
    x = add("autonomy", cmd_simple_setting, "autonomy level L1..L4")
    x.add_argument("level")
    x = add("profile", cmd_simple_setting, "noise profile quiet|balanced|aggressive")
    x.add_argument("level")
    for name in ("kill", "release", "pause", "resume"):
        x = add(name, cmd_kill, f"{name} the engagement")
        x.add_argument("reason", nargs="*")

    x = add("session", cmd_session, "session vault (operator)")
    x.add_argument("action", choices=["add", "import", "capture", "list", "delete"])
    x.add_argument("name", nargs="?")
    x.add_argument("file", nargs="?")
    x.add_argument("-H", "--header", action="append")
    x.add_argument("--cookie")
    x.add_argument("--bearer")
    x.add_argument("--role")
    x.add_argument("--tenant")
    x.add_argument("--note")
    x.add_argument("--login", help="login URL for `capture` (headed browser, you log in)")
    x = add("marker", cmd_marker, "unique markers for controlled experiments")
    x.add_argument("action", choices=["new", "list"], nargs="?", default="new")
    x.add_argument("--kind")
    x.add_argument("--owner")
    x.add_argument("--note")

    x = add("probe", cmd_probe, "send ONE request through the gate (recorded + sealed)")
    x.add_argument("url")
    x.add_argument("-X", "--method", default="GET")
    x.add_argument("-H", "--header", action="append")
    x.add_argument("-d", "--data")
    x.add_argument("--as", "--session", dest="session")
    x.add_argument("--follow", action="store_true")
    x.add_argument("--label")
    x.add_argument("--round")
    x.add_argument("--preview", type=int, default=1500)
    x = add("replay", cmd_replay, "replay a recorded op with changes")
    x.add_argument("op")
    x.add_argument("--as", "--session", dest="session")
    x.add_argument("--no-session", action="store_true")
    x.add_argument("-H", "--header", action="append")
    x.add_argument("--drop", action="append")
    x.add_argument("--url")
    x.add_argument("-X", "--method")
    x.add_argument("-d", "--data")
    x.add_argument("--label")
    x = add("ops", cmd_ops, "search recorded evidence")
    x.add_argument("--q")
    x.add_argument("--host")
    x.add_argument("--status", type=int)
    x.add_argument("--method")
    x.add_argument("--limit", type=int, default=50)
    x = add("op", cmd_op, "show one recorded op")
    x.add_argument("op")
    x.add_argument("--body", action="store_true")
    x.add_argument("--max", type=int, default=20000)
    x = add("diff", cmd_diff, "normalised diff of two ops")
    x.add_argument("a")
    x.add_argument("b")

    x = add("exp", cmd_exp, "run a deterministic experiment (verdict by code)")
    x.add_argument("kind")
    x.add_argument("--spec", help="JSON file or inline JSON with the parameters")
    x.add_argument("-p", "--param", action="append", help="key=value (dotted keys, JSON values)")
    x.add_argument("--thesis")
    x.add_argument("--url")
    x.add_argument("-X", "--method")
    x.add_argument("-H", "--header", action="append")
    x.add_argument("-d", "--data")
    x.add_argument("--as", "--session", dest="session")
    x.add_argument("--marker")
    x.add_argument("--round")
    x = add("triad", cmd_triad, "authorisation triad (positive / negative / test)")
    x.add_argument("--thesis", required=True)
    x.add_argument("--pos", required=True, help="URL of YOUR object (positive control)")
    x.add_argument("--neg", required=True, help="URL of a missing object (negative control)")
    x.add_argument("--test", required=True, help="URL of the OTHER tenant's object")
    x.add_argument("--pos-marker", required=True)
    x.add_argument("--prot-marker", required=True)
    x.add_argument("--as", "--session", dest="session", help="session used for all legs unless overridden")
    x.add_argument("--pos-session")
    x.add_argument("--neg-session")
    x.add_argument("--test-session")
    x.add_argument("-X", "--method", default="GET")
    x.add_argument("-H", "--header", action="append")
    x.add_argument("-d", "--data")
    x.add_argument("--verify", help="authorised read-back URL for write-side tests")
    x.add_argument("--verify-session")
    x.add_argument("--expect", help="value the read-back must show after the write")
    x.add_argument("--bug-class", default="authz-idor")
    x.add_argument("--round")
    x = add("verdicts", cmd_verdicts, "list verdicts / show one")
    x.add_argument("id", nargs="?")
    x.add_argument("--kind")
    x.add_argument("--verdict")
    x.add_argument("--limit", type=int, default=50)

    x = add("noise", cmd_noise, "noise gate: check a claim against 119 closure classes")
    x.add_argument("action", choices=["check", "list"])
    x.add_argument("title", nargs="?", default="")
    x.add_argument("description", nargs="?", default="")
    x = add("ledger", cmd_ledger, "closed ground: list | check | add | reopen | candidates")
    x.add_argument("action", nargs="?", choices=["list", "check", "add", "reopen", "candidates"], default="list")
    x.add_argument("id", nargs="?")
    x.add_argument("--class", dest="bug_class")
    x.add_argument("--target")
    x.add_argument("--thesis")
    x.add_argument("--verdict")
    x.add_argument("--cond", action="append", help="condition key=value")
    x.add_argument("--method")
    x.add_argument("--reopen-if")
    x.add_argument("--verdict-id", action="append")
    x.add_argument("--because")
    x = add("finding", cmd_finding, "findings: new | list | show | update | gate | status | signoff | dup-check | retest")
    x.add_argument("action", choices=["new", "list", "show", "update", "gate", "status", "signoff", "dup-check", "retest"])
    x.add_argument("id", nargs="?")
    x.add_argument("status", nargs="?")
    x.add_argument("--title")
    x.add_argument("--class", dest="bug_class")
    x.add_argument("--target")
    x.add_argument("--endpoint")
    x.add_argument("--param")
    x.add_argument("--summary")
    x.add_argument("--severity")
    x.add_argument("--verdict", action="append")
    x.add_argument("--op", action="append")
    x.add_argument("--force", action="store_true")
    x.add_argument("--set", action="append", help="field=value for update")
    x.add_argument("--note")
    x.add_argument("--by")
    x.add_argument("--override", action="store_true")
    x.add_argument("--result", choices=["fixed", "not-fixed", "inconclusive"])
    x.add_argument("--verdict-id")
    x = add("report", cmd_report, "write a report: <finding-id> | engagement | sarif")
    x.add_argument("what")
    x.add_argument("--platform", choices=["hackerone", "bugcrowd", "intigriti", "yeswehack", "generic"])
    x.add_argument("--format", choices=["md", "html", "json"], default="md")
    x.add_argument("--out")
    x.add_argument("--print", action="store_true")
    x = add("round", cmd_round, "hunting rounds: start | end")
    x.add_argument("action", choices=["start", "end"])
    x.add_argument("id", nargs="?")
    x.add_argument("--specialist")
    x.add_argument("--thesis")
    x.add_argument("--target")
    x.add_argument("--outcome")
    x.add_argument("--notes")

    x = add("recon", cmd_recon, "recon through the gate: subdomains|resolve|probe|crawl|urls|js|params|ports|nuclei|full")
    x.add_argument("step")
    x.add_argument("--domain")
    x.add_argument("--hosts", nargs="*")
    x.add_argument("--urls", nargs="*")
    x.add_argument("--url")
    x.add_argument("--depth", type=int)
    x.add_argument("--tags")
    x.add_argument("--wait", action="store_true")
    x = add("job", cmd_job, "daemon job status")
    x.add_argument("id", nargs="?")
    for name in ("graph", "rank", "coverage", "import"):
        x = add(name, cmd_graph, f"asset graph: {name}")
        x.add_argument("--kind")
        x.add_argument("--q")
        x.add_argument("--limit", type=int, default=50)
        if name == "import":
            x.add_argument("tool")
            x.add_argument("file")
    x = add("run", cmd_run, "run a security tool inside the cage (scope + rate + identification)")
    x.add_argument("--timeout", type=int, default=1800)
    x.add_argument("--quiet", action="store_true")
    x.add_argument("argv", nargs=argparse.REMAINDER)
    x = add("oob", cmd_oob, "out-of-band callbacks: status | new | poll")
    x.add_argument("action", choices=["status", "new", "poll"])
    x.add_argument("token", nargs="?")
    x.add_argument("--purpose")
    x.add_argument("--wait", type=int, default=15)

    add("approvals", cmd_approvals, "list approvals")
    for name in ("approve", "deny"):
        x = add(name, cmd_approvals, f"{name} a pending action (operator)")
        x.add_argument("id")
    x = add("hint", cmd_hint, "send a note to the running agent (operator)")
    x.add_argument("text", nargs="+")
    x = add("mission", cmd_mission, "headless Claude missions: start | list | log | say | model | interrupt | stop")
    x.add_argument("action", choices=["start", "list", "log", "say", "model", "interrupt", "stop"])
    x.add_argument("id", nargs="?")
    x.add_argument("rest", nargs="*")
    x.add_argument("--kind", default="hunt")
    x.add_argument("--prompt", nargs="*")
    x.add_argument("--model")
    x.add_argument("--effort", choices=models.EFFORTS)
    x.add_argument("--agent")
    x.add_argument("--max-turns", type=int)
    x.add_argument("--budget", type=float, help="--max-budget-usd (API-equivalent estimate)")
    x.add_argument("--permission-mode", default="default")
    x.add_argument("--after", type=int, default=0)

    x = add("models", cmd_models, "Model Studio: show|list|presets|preset|set|unset|pin|unpin|effort|fallback|"
                                  "parallel|missions|flag|guard|live|route|history")
    x.add_argument("action", nargs="?", default="show")
    x.add_argument("rest", nargs="*")
    x.add_argument("--live", action="store_true", help="with `set main`: also switch running missions/terminals")
    x.add_argument("--target", default="all", help="for `live`: all | mission:ID | terminal:ID")
    x.add_argument("--at", type=float, help="limit guard threshold (0-1)")
    x.add_argument("--to", help="limit guard downshift model")

    x = add("audit", cmd_audit, "audit chain: verify | tail")
    x.add_argument("action", choices=["verify", "tail"], nargs="?", default="verify")
    x.add_argument("-n", type=int, default=40)
    x.add_argument("--evidence", action="store_true", help="also re-hash every evidence blob")
    x = add("apts", cmd_apts, "OWASP APTS Tier-1 self-assessment")
    x.add_argument("--md", action="store_true")
    x = add("notify", cmd_notify, "notifications: set | test (operator)")
    x.add_argument("action", choices=["set", "test"])
    x.add_argument("--discord", dest="discord_webhook")
    x.add_argument("--slack", dest="slack_webhook")
    x.add_argument("--telegram-token", dest="telegram_bot_token")
    x.add_argument("--telegram-chat", dest="telegram_chat_id")
    x.add_argument("--webhook", dest="webhook_url")
    x = add("config", cmd_config, "RoE config: get [path] | set path value (operator)")
    x.add_argument("action", choices=["get", "set"])
    x.add_argument("path", nargs="?")
    x.add_argument("value", nargs="?")
    x = add("cvss", cmd_cvss, "score a CVSS 3.1 / 4.0 vector")
    x.add_argument("vector")
    x = add("knowledge", cmd_knowledge, "bundled knowledge packs")
    x.add_argument("name", nargs="?")
    x = add("export", cmd_export, "zip reports, audit chain and evidence index")
    x.add_argument("--out")
    x = add("hook", cmd_hook, argparse.SUPPRESS)
    x.add_argument("event")
    add("mcp", cmd_mcp, argparse.SUPPRESS)
    # hook / mcp are entry points for Claude Code, not for people: keep them out of --help
    hidden = {"hook", "mcp"}
    sp._choices_actions = [a for a in sp._choices_actions if a.dest not in hidden]
    sp.metavar = "{" + ",".join(k for k in sp.choices if k not in hidden) + "}"
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args) or 0)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    except PermissionError as e:
        print(f"{C.R}refused:{C.X} {e}", file=sys.stderr)
        return 5
    except (ValueError, KeyError) as e:
        print(f"{C.R}m0n:{C.X} {e}", file=sys.stderr)
        return 2


_ = (shutil, time, write_json_atomic)
