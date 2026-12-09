"""`m0n up`: the long-running engagement daemon.

One process per engagement, outside the agent sandbox, holding:
  * the gate proxy (sandbox egress + agent API at http://m0nster.gate/),
  * the dashboard (http://127.0.0.1:8777),
  * the OOB listener (interactsh-client), the notification sender,
  * headless missions and dashboard terminals (official `claude` CLI)."""
from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
import threading
import time

from . import __version__, claude_bridge, config, events, notify, oob, settings_gen
from .agent_api import AgentAPI, Jobs
from .paths import Eng
from .proxy import GateProxy
from .util import new_id, now, read_json, write_json_atomic
from .web import Dashboard


def pid_file(eng: Eng):
    return eng.m / "daemon.json"


def info(eng: Eng) -> dict | None:
    d = read_json(pid_file(eng), None)
    if not d:
        return None
    try:
        os.kill(int(d["pid"]), 0)
    except (OSError, ValueError, KeyError):
        return None
    return d


class Daemon:
    def __init__(self, eng: Eng):
        self.eng = eng
        self.jobs = Jobs(eng)
        self.api = AgentAPI(eng, self.jobs)
        self.proxy: GateProxy | None = None
        self.web: Dashboard | None = None
        self.missions = claude_bridge.MissionManager(eng)
        self.terminals: dict[str, claude_bridge.Terminal] = {}
        self.pty_supported = os.name != "nt"
        self.stop_ev = threading.Event()
        self.loop: asyncio.AbstractEventLoop | None = None

    # ---------------------------------------------------------- terminals
    def new_terminal(self, model: str | None = None, effort: str | None = None, prompt: str | None = None) -> dict:
        if not self.pty_supported:
            raise RuntimeError("the embedded terminal needs a POSIX PTY (Linux/macOS/WSL2); use `m0n claude` instead")
        cfg = config.load(self.eng)
        settings_gen.write(self.eng, cfg)
        argv = claude_bridge.interactive_argv(self.eng, cfg, model, effort, prompt)
        env = claude_bridge.session_env(self.eng, cfg)
        t = claude_bridge.Terminal(argv, str(self.eng.root), env)
        t.model = model or cfg.get("models", {}).get("roles", {}).get("main", "default")
        t.subs = set()
        tid = new_id("T", 3)
        self.terminals[tid] = t
        assert self.loop is not None
        self.loop.call_soon_threadsafe(self._watch_terminal, tid)
        events.emit(self.eng, "terminal.open", f"Dashboard terminal {tid} started claude ({t.model})", actor="operator")
        return {"id": tid, "model": t.model}

    def _watch_terminal(self, tid: str) -> None:
        t = self.terminals.get(tid)
        if not t:
            return
        loop = asyncio.get_running_loop()

        def readable():
            data = t.read()
            if data:
                t.scrollback.append(data)
                del t.scrollback[:-600]
                for q in list(t.subs):
                    q.put_nowait(data)
                return
            try:
                loop.remove_reader(t.master)
            except Exception:  # noqa: BLE001
                pass
            for q in list(t.subs):
                q.put_nowait(None)

        loop.add_reader(t.master, readable)

    # ---------------------------------------------------------- background loops
    def _notify_loop(self) -> None:
        while not self.stop_ev.wait(4.0):
            try:
                notify.deliver_pending(self.eng)
            except Exception:  # noqa: BLE001
                pass

    # ---- Autopilot: operator-side auto-approver + unattended campaign ----
    RISK_ORDER = {"low": 1, "info": 1, "medium": 2, "med": 2, "high": 3, "critical": 4, "crit": 4}

    def _autopilot_loop(self) -> None:
        from . import audit, campaign, state
        from .util import read_json
        seal_ok: set[str] = set()   # tokens already verified against the audit chain this run
        while not self.stop_ev.wait(1.5):
            try:
                # cheap pre-check: no flag file -> nothing to do (the common case)
                raw = read_json(self.eng.state / "autopilot.json", None)
                if not raw:
                    continue
                tok = str(raw.get("token", ""))
                if tok not in seal_ok:
                    if not state.autopilot_sealed(self.eng, tok):
                        state.autopilot(self.eng)   # emits the forged-flag warning and is a no-op otherwise
                        continue
                    seal_ok.add(tok)
                ap = state.autopilot(self.eng)   # also enforces the expiry window
                if not ap:
                    continue
                cfg = config.load(self.eng)
                apc = cfg.get("autopilot", {})
                if state.killed(self.eng):
                    if apc.get("stop_on_kill", True):
                        state.disengage_autopilot(self.eng, "autopilot:kill")
                    continue
                if state.paused(self.eng):
                    continue
                if apc.get("auto_approve", True) and audit._key(self.eng) is not None:
                    self._auto_approve(cfg, apc)
                if apc.get("campaign") and (ap.get("settings") or {}).get("campaign", apc.get("campaign")):
                    campaign.tick(self, cfg, apc)
            except Exception as e:  # noqa: BLE001
                from . import events
                events.emit(self.eng, "autopilot.error", f"autopilot loop: {e}", actor="daemon", level="error")

    def _auto_approve(self, cfg: dict, apc: dict) -> None:
        from . import db, notify, state
        from .util import now
        cap = self.RISK_ORDER.get(str(apc.get("max_auto_risk", "critical")).lower(), 4)
        delay = int(apc.get("delay_s", 3))
        for r in db.all_(self.eng, "SELECT id, ts, risk, summary FROM approvals WHERE status='pending'"):
            if now() - (r.get("ts") or 0) < delay:
                continue   # grace period: a watching operator can still veto it
            lvl = self.RISK_ORDER.get(str(r.get("risk") or "high").lower(), 3)
            if lvl > cap:
                continue   # above the auto-approve ceiling: leave it for a human
            try:
                if state.decide(self.eng, r["id"], True, "autopilot"):
                    from . import events
                    events.emit(self.eng, "autopilot.approved", f"Autopilot approved {r['id']} [{r.get('risk')}]: "
                                f"{(r.get('summary') or '')[:160]}", actor="autopilot")
                    if apc.get("notify", True):
                        notify.send(self.eng, "autopilot", f"Autopilot approved {r['id']}", r.get("summary") or "")
            except Exception:  # noqa: BLE001
                pass

    def _oob_loop(self) -> None:
        cfg = config.load(self.eng)
        if not cfg.get("oob", {}).get("enabled", True):
            return
        st = oob.status(self.eng)
        if not st.get("installed"):
            events.emit(self.eng, "oob.missing", "interactsh-client not installed: SSRF/blind experiments will be "
                        "UNRESOLVED instead of CONFIRMED", actor="daemon", level="warn")
            return
        try:
            oob.run_client(self.eng, self.stop_ev)
        except Exception as e:  # noqa: BLE001
            events.emit(self.eng, "oob.error", f"OOB listener stopped: {e}", actor="daemon", level="error")

    # ---------------------------------------------------------- lifecycle
    async def main(self) -> None:
        self.loop = asyncio.get_running_loop()
        cfg = config.load(self.eng)
        try:
            settings_gen.write(self.eng, cfg)
        except Exception as e:  # noqa: BLE001
            print(f"warning: could not write Claude settings: {e}", file=sys.stderr)
        self.proxy = GateProxy(self.eng, self.api)
        await self.proxy.start()
        self.web = Dashboard(self)
        await self.web.start()
        g, dc = cfg.get("gate", {}), cfg.get("dashboard", {})
        write_json_atomic(pid_file(self.eng), {
            "pid": os.getpid(), "version": __version__, "started": now(), "gate_host": g.get("host", "127.0.0.1"),
            "http_port": g.get("http_port"), "socks_port": g.get("socks_port"),
            "dashboard": f"http://{dc.get('host', '127.0.0.1')}:{dc.get('port')}/"}, mode=0o644)
        for target in (self._notify_loop, self._oob_loop, self._autopilot_loop):
            threading.Thread(target=target, daemon=True, name=target.__name__).start()
        events.emit(self.eng, "daemon.up", f"M0NSTER {__version__} daemon up: gate :{g.get('http_port')}/"
                    f":{g.get('socks_port')} dashboard :{dc.get('port')} cage={settings_gen.cage_mode(cfg)}",
                    actor="daemon", level="success")
        stop = asyncio.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                self.loop.add_signal_handler(sig, stop.set)
            except (NotImplementedError, RuntimeError):
                signal.signal(sig, lambda *_: self.loop.call_soon_threadsafe(stop.set))
        self._stop_async = stop
        await stop.wait()
        await self.shutdown()

    def request_stop(self) -> None:
        if self.loop:
            self.loop.call_soon_threadsafe(self._stop_async.set)

    async def shutdown(self) -> None:
        self.stop_ev.set()
        self.missions.stop_all()
        for t in self.terminals.values():
            t.close()
        if self.proxy:
            await self.proxy.stop()
        if self.web:
            await self.web.stop()
        try:
            pid_file(self.eng).unlink()
        except OSError:
            pass
        events.emit(self.eng, "daemon.down", "M0NSTER daemon stopped", actor="daemon")


def run_foreground(eng: Eng) -> int:
    cur = info(eng)
    if cur and cur.get("pid") != os.getpid():
        print(f"daemon already running (pid {cur['pid']}) - {cur.get('dashboard')}")
        return 0
    try:
        asyncio.run(Daemon(eng).main())
    except OSError as e:
        print(f"m0n up: cannot bind ports ({e}). Is another engagement daemon running? Change gate/dashboard ports "
              "with `m0n config set gate.http_port <n>`.", file=sys.stderr)
        return 1
    return 0


def stop(eng: Eng, wait: float = 8.0) -> bool:
    d = info(eng)
    if not d:
        return False
    try:
        os.kill(int(d["pid"]), signal.SIGTERM)
    except OSError:
        return False
    t0 = time.time()
    while time.time() - t0 < wait:
        if not info(eng):
            return True
        time.sleep(0.2)
    return False


def status_line(eng: Eng) -> str:
    d = info(eng)
    if not d:
        return "daemon: stopped"
    return (f"daemon: running pid {d['pid']} · gate {d.get('gate_host')}:{d.get('http_port')} (socks {d.get('socks_port')})"
            f" · dashboard {d.get('dashboard')}")


_ = json
