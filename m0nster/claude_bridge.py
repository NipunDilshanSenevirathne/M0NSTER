"""Bridge to the OFFICIAL Claude Code CLI you are logged into with your own
Claude Pro / Max plan.

M0NSTER never reads, stores, proxies or forwards Claude credentials. It only
starts the unmodified `claude` binary as you, on your machine:

* interactive sessions (your terminal, or the dashboard's embedded terminal);
* headless "missions": `claude -p` with stream-json in/out. M0NSTER speaks the
  CLI's documented control protocol on stdin/stdout (the same one the official
  Agent SDK uses): `initialize`, `set_model` (live model switch), `interrupt`,
  `set_permission_mode`, `get_context_usage`, and answers `can_use_tool`
  permission prompts (`--permission-prompt-tool stdio`) from the M0NSTER
  approvals queue.

Subscription guard: Claude Code prefers ANTHROPIC_AUTH_TOKEN / ANTHROPIC_API_KEY
/ cloud-provider variables over your /login plan, and in `-p` mode an API key
in the environment is always used. With `claude.subscription_only` (default)
M0NSTER removes those variables from the child environment so the CLI falls
back to your plan login. Check your plan's terms for programmatic use."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time

from . import audit, config, db, events, guard, models, state
from .paths import PLUGIN_ROOT, Eng
from .util import new_id, now, truncate

_CACHE: dict = {}
API_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK",
           "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "ANTHROPIC_AWS_API_KEY")
AUTO_TOOLS = {"Read", "Grep", "Glob", "LS", "TodoWrite", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet",
              "Agent", "Task", "WebSearch", "Skill", "ToolSearch", "NotebookRead", "Monitor"}
READ_BASH = re.compile(r"^\s*(m0n\s|ls\b|cat\b|head\b|tail\b|wc\b|grep\b|rg\b|jq\b|file\b|strings\b|sort\b|uniq\b|"
                       r"cut\b|tr\b|sed\s+-n\b|tree\b|pwd\b|echo\b|base64\b|xxd\b|diff\b|stat\b|du\b|which\b)")


# ---------------------------------------------------------------- discovery
def find_claude(cfg: dict | None = None) -> str | None:
    b = (cfg or {}).get("claude", {}).get("binary") or "claude"
    return shutil.which(b) or (b if os.path.isfile(b) else None)


def _run(args: list[str], timeout: int = 20, env: dict | None = None) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def version(exe: str | None) -> tuple[int, ...]:
    if not exe:
        return ()
    if exe in _CACHE.get("ver", {}):
        return _CACHE["ver"][exe]
    rc, out = _run([exe, "--version"])
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out or "")
    v = tuple(int(x) for x in m.groups()) if m else ()
    _CACHE.setdefault("ver", {})[exe] = v
    return v


def child_env(cfg: dict | None = None, base: dict | None = None) -> tuple[dict, list[str]]:
    env = dict(base if base is not None else os.environ)
    removed: list[str] = []
    if (cfg or {}).get("claude", {}).get("subscription_only", True):
        for k in API_ENV:
            if env.pop(k, None) is not None:
                removed.append(k)
    return env, removed


def _user_api_key_helper() -> bool:
    for p in (os.path.expanduser("~/.claude/settings.json"), os.path.expanduser("~/.claude/settings.local.json")):
        try:
            with open(p, encoding="utf-8") as fh:
                if "apiKeyHelper" in json.load(fh):
                    return True
        except (OSError, ValueError):
            continue
    return False


def status(cfg: dict | None = None) -> dict:
    exe = find_claude(cfg)
    if not exe:
        return {"installed": False, "hint": "Install Claude Code (https://code.claude.com), run `claude`, and /login "
                                            "with your Pro or Max plan."}
    env, removed = child_env(cfg)
    rc, out = _run([exe, "auth", "status"], env=env)
    try:
        a = json.loads(out[out.find("{"):out.rfind("}") + 1]) if "{" in out else {}
    except ValueError:
        a = {}
    safe = {k: v for k, v in a.items() if not any(s in k.lower() for s in ("token", "key", "secret", "credential"))}
    method = safe.get("authMethod", "none")
    billing = {"claude.ai": "subscription", "oauth_token": "subscription (setup-token)", "none": "not logged in",
               "api_key": "API credits (Console key)", "api_key_helper": "API credits (apiKeyHelper)",
               "third_party": "cloud provider"}.get(method, method)
    warn = []
    if method in ("api_key", "api_key_helper", "third_party"):
        warn.append("This login bills API credits / a cloud account, not your Claude plan. Run `claude auth login` "
                    "with your Pro/Max account.")
    if _user_api_key_helper():
        warn.append("Your ~/.claude settings define apiKeyHelper, which outranks the subscription login.")
    if removed:
        warn.append("Subscription guard removed " + ", ".join(removed) + " from Claude's environment.")
    v = version(exe)
    return {"installed": True, "path": exe, "version": ".".join(map(str, v)) or "?", "auth": safe,
            "logged_in": bool(safe.get("loggedIn")), "billing": billing, "warnings": warn,
            "plugin_installed": plugin_installed(exe), "subscription_only": bool(
                (cfg or {}).get("claude", {}).get("subscription_only", True))}


def plugin_installed(exe: str | None = None) -> bool:
    if "plug" in _CACHE and time.time() - _CACHE["plug_t"] < 120:
        return _CACHE["plug"]
    exe = exe or find_claude()
    ok = False
    if exe:
        rc, out = _run([exe, "plugin", "list", "--json"], 30)
        try:
            items = json.loads(out[out.find("["):out.rfind("]") + 1]) if "[" in out else []
            ok = any("m0nster" in json.dumps(i).lower() for i in items)
        except ValueError:
            ok = "m0nster" in out.lower()
    _CACHE.update({"plug": ok, "plug_t": time.time()})
    return ok


def base_args(eng: Eng, cfg: dict, model: str | None = None, effort: str | None = None) -> list[str]:
    args: list[str] = []
    if eng.claude_settings.exists():
        args += ["--settings", str(eng.claude_settings)]
    mode = cfg.get("claude", {}).get("plugin_mode", "auto")
    if mode == "plugin-dir" or (mode == "auto" and not plugin_installed()):
        args += ["--plugin-dir", str(PLUGIN_ROOT)]
    args += models.launch_args(cfg.get("models", {}), override=model, effort=effort)
    args += list(cfg.get("claude", {}).get("extra_args") or [])
    return args


def interactive_argv(eng: Eng, cfg: dict, model: str | None = None, effort: str | None = None,
                     prompt: str | None = None) -> list[str]:
    exe = find_claude(cfg) or "claude"
    argv = [exe] + base_args(eng, cfg, model, effort) + ["--name", f"M0NSTER {cfg.get('name') or 'engagement'}"]
    if prompt:
        argv.append(prompt)
    return argv


def session_env(eng: Eng, cfg: dict | None = None, mission: bool = False) -> dict:
    env, _ = child_env(cfg or config.load(eng))
    env["M0NSTER_ENGAGEMENT"] = str(eng.root)
    env["PYTHONPATH"] = str(PLUGIN_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    if mission:
        env["M0NSTER_MISSION"] = "1"
    return env


def cli_probe(cfg: dict | None = None, timeout: float = 45.0) -> dict:
    """Ask the installed CLI - with no prompt, so no model call and no plan usage -
    for its live model list (`initialize`) and plan usage windows (`get_usage`).
    The model list is account-specific: it is what /model would offer you."""
    exe = find_claude(cfg)
    if not exe:
        return {"ok": False, "error": "claude not installed"}
    env, _ = child_env(cfg)
    argv = [exe, "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
            "--strict-mcp-config"]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=env, text=True, bufsize=1, cwd=os.path.expanduser("~"))
    except OSError as e:
        return {"ok": False, "error": str(e)}
    out: dict = {"ok": False}
    deadline = time.time() + timeout

    def send(rid: str, subtype: str) -> None:
        assert proc.stdin
        proc.stdin.write(json.dumps({"type": "control_request", "request_id": rid,
                                     "request": {"subtype": subtype}}) + "\n")
        proc.stdin.flush()

    try:
        send("req_1_init", "initialize")
        assert proc.stdout
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get("type") != "control_response":
                continue
            r = m.get("response") or {}
            if r.get("request_id") == "req_1_init":
                resp = r.get("response") or {}
                out["models"] = [{k: x.get(k) for k in ("value", "resolvedModel", "displayName", "description",
                                                        "supportsEffort", "supportedEffortLevels", "supportsFastMode")}
                                 for x in resp.get("models") or []]
                acct = resp.get("account") or {}
                out["account"] = {k: acct.get(k) for k in ("tokenSource", "apiProvider", "subscriptionType") if k in acct}
                out["version"] = resp.get("claude_code_version")
                send("req_2_usage", "get_usage")
            elif r.get("request_id") == "req_2_usage":
                u = r.get("response") or {}
                out["usage"] = {"subscription_type": u.get("subscription_type"),
                                "rate_limits_available": u.get("rate_limits_available"),
                                "rate_limits": u.get("rate_limits")}
                out["ok"] = True
                break
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.terminate()
            proc.wait(5)
        except Exception:  # noqa: BLE001
            proc.kill()
    out["ts"] = time.time()
    return out


# ---------------------------------------------------------------- headless missions
class Mission:
    """One `claude -p` process driven over the stream-json control protocol."""

    def __init__(self, eng: Eng, mid: str, argv: list[str], prompt: str, model: str):
        self.eng, self.id, self.argv, self.model, self.prompt = eng, mid, argv, model, prompt
        eng.missions.mkdir(parents=True, exist_ok=True)
        self.log_path = eng.missions / f"{mid}.jsonl"
        self.proc: subprocess.Popen | None = None
        self.claude_session: str | None = None
        self.wlock = threading.Lock()
        self.listeners: list = []
        self.pending: dict[str, dict] = {}
        self.perm_waits: dict[str, str] = {}      # CLI request id -> M0NSTER approval id
        self.counter = 0
        self.rate: dict = {}
        self.context: dict = {}
        self.busy = False

    # --- plumbing
    def _send(self, obj: dict) -> None:
        if not self.proc or self.proc.poll() is not None or not self.proc.stdin:
            raise RuntimeError("mission is not running")
        with self.wlock:
            self.proc.stdin.write(json.dumps(obj) + "\n")
            self.proc.stdin.flush()

    def control(self, subtype: str, timeout: float = 30.0, **fields) -> dict:
        self.counter += 1
        rid = f"req_{self.counter}_{os.urandom(4).hex()}"
        slot = {"event": threading.Event(), "result": None}
        self.pending[rid] = slot
        self._send({"type": "control_request", "request_id": rid, "request": {"subtype": subtype, **fields}})
        if not slot["event"].wait(timeout):
            self.pending.pop(rid, None)
            raise TimeoutError(f"control request {subtype} timed out")
        res = slot["result"] or {}
        if res.get("subtype") == "error":
            raise RuntimeError(res.get("error") or f"{subtype} failed")
        return res.get("response") or {}

    def _log(self, obj: dict) -> None:
        obj.setdefault("_ts", now())
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")
        for q in list(self.listeners):
            try:
                q.put_nowait(obj)
            except Exception:  # noqa: BLE001
                pass

    # --- lifecycle
    def start(self) -> None:
        cfg = config.load(self.eng)
        self.proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=str(self.eng.root),
                                     env=session_env(self.eng, cfg, mission=True), text=True, bufsize=1)
        db.update(self.eng, "missions", "id", self.id, {"pid": self.proc.pid, "status": "running"})
        threading.Thread(target=self._read, daemon=True, name=f"mission-{self.id}").start()
        threading.Thread(target=self._read_err, daemon=True).start()
        try:
            self.control("initialize", timeout=90, hooks=None, forwardSubagentText=True)
        except Exception as e:  # noqa: BLE001
            self._log({"type": "m0nster/warn", "text": f"initialize: {e}"})
        self.say(self.prompt)

    def say(self, text: str) -> None:
        self._send({"type": "user", "message": {"role": "user", "content": text},
                    "parent_tool_use_id": None, "session_id": "default"})
        self.busy = True
        self._log({"type": "m0nster/operator", "text": text})

    def switch_model(self, model: str, by: str = "operator") -> dict:
        if not models.valid_model(model):
            raise ValueError(f"invalid model id {model!r}")
        old = self.model
        resp = self.control("set_model", timeout=45, model=None if model == "default" else model)
        self.model = model
        db.update(self.eng, "missions", "id", self.id, {"model": model})
        db.insert(self.eng, "model_events", {"ts": now(), "session": self.claude_session or self.id,
                                             "scope": f"mission {self.id}", "from_model": old, "to_model": model,
                                             "reason": f"live switch by {by}"})
        audit.append(self.eng, by, "model.switch", {"mission": self.id, "from": old, "to": model})
        events.emit(self.eng, "model.switch", f"Mission {self.id}: live model switch {old} -> {model}",
                    actor=by, level="warn")
        self._log({"type": "m0nster/model", "from": old, "to": model, "by": by})
        return {"ok": True, "from": old, "to": model, "response": resp}

    def interrupt(self) -> None:
        self.control("interrupt", timeout=20)
        self._log({"type": "m0nster/interrupt"})

    def set_permission_mode(self, mode: str) -> None:
        if mode not in ("default", "acceptEdits", "plan", "dontAsk", "auto"):
            raise ValueError("mode must be default|acceptEdits|plan|dontAsk|auto")
        self.control("set_permission_mode", mode=mode)

    def context_usage(self) -> dict:
        self.context = self.control("get_context_usage", timeout=20)
        return self.context

    def plan_usage(self) -> dict:
        """Session cost plus the plan's rate-limit windows, as the CLI reports them."""
        return self.control("get_usage", timeout=20)

    def stop(self) -> None:
        if not self.proc or self.proc.poll() is not None:
            return
        try:
            self.control("interrupt", timeout=5)
        except Exception:  # noqa: BLE001
            pass
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        for _ in range(40):
            if self.proc.poll() is not None:
                return
            time.sleep(0.25)
        self.proc.terminate()

    def alive(self) -> bool:
        return bool(self.proc and self.proc.poll() is None)

    # --- permission prompts from the CLI (`--permission-prompt-tool stdio`)
    def _answer(self, rid: str, payload: dict | None = None, error: str | None = None) -> None:
        resp = ({"subtype": "error", "request_id": rid, "error": error} if error else
                {"subtype": "success", "request_id": rid, "response": payload or {}})
        try:
            self._send({"type": "control_response", "response": resp})
        except RuntimeError:
            pass

    def _can_use_tool(self, rid: str, req: dict) -> None:
        tool, tin = req.get("tool_name", ""), req.get("input") or {}
        try:
            cfg = config.load(self.eng)
            res = guard.assess(tool, tin, self.eng, cfg, str(self.eng.root))
            summ = truncate(tin.get("command") or tin.get("url") or tin.get("file_path") or json.dumps(tin)[:300], 300)
            if res["decision"] == "deny":
                self._answer(rid, {"behavior": "deny", "message": "M0NSTER cage: " + res["reason"]})
                return
            level = cfg.get("autonomy", "L2")
            auto = res["decision"] == "allow" and (
                level == "L4" or tool in AUTO_TOOLS or tool.startswith("mcp__plugin_m0nster")
                or (tool == "Bash" and READ_BASH.match(str(tin.get("command", ""))) and not
                    guard.STATE_METHOD.search(str(tin.get("command", ""))))
                or (tool in ("Write", "Edit", "MultiEdit", "NotebookEdit")
                    and str(tin.get("file_path", "")).startswith(str(self.eng.root))))
            if auto:
                self._answer(rid, {"behavior": "allow", "updatedInput": tin})
                return
            aid = state.request_approval(self.eng, tool, summ, tin, res.get("reason") or "permission prompt",
                                         res.get("risk", ""), self.claude_session or self.id)
            self.perm_waits[rid] = aid
            self._log({"type": "m0nster/approval", "approval": aid, "tool": tool, "summary": summ})
            st = state.wait_decision(self.eng, aid, float(cfg.get("approvals", {}).get("timeout", 300)))
            self.perm_waits.pop(rid, None)
            if st == "allowed":
                self._answer(rid, {"behavior": "allow", "updatedInput": tin})
            else:
                self._answer(rid, {"behavior": "deny", "message": f"M0NSTER approval {aid} {st}: no explicit "
                                   "operator approval, so the action was not taken."})
        except Exception as e:  # noqa: BLE001
            self._answer(rid, {"behavior": "deny", "message": f"M0NSTER permission handler error (fail-closed): {e}"})

    # --- limits-aware routing (subscription rate windows)
    def _rate_limit(self, info: dict) -> None:
        kind = info.get("rateLimitType") or "window"
        self.rate[kind] = info
        # newer CLIs also report every subscription window, not just the limiting one (fractions, may pass 1.0)
        for wk, wv in (info.get("unifiedWindows") or {}).items():
            if isinstance(wv, dict) and wk != kind:
                self.rate[wk] = {**wv, "rateLimitType": wk}
        util, st = info.get("utilization"), info.get("status")
        db.meta_set(self.eng, "plan_rate_limits", json.dumps(self.rate))
        cfg = config.load(self.eng)
        lg = cfg.get("models", {}).get("limit_guard", {}) or {}
        msg = f"Plan window {kind}: {st}" + (f" ({util:.0%} used)" if isinstance(util, (int, float)) else "")
        events.emit(self.eng, "plan.limit", msg, info, actor="claude", level="warn" if st != "allowed" else "info")
        if st == "rejected":
            events.emit(self.eng, "mission.blocked", f"Mission {self.id}: plan limit reached ({kind}); resets at "
                        f"{info.get('resetsAt')}", actor="claude", level="error")
            return
        if not lg.get("enabled", True):
            return
        thr = float(lg.get("warn_at", 0.85))
        target = lg.get("downshift_to", "sonnet")
        opus_window = kind in ("seven_day_opus",) or (kind in ("five_hour", "seven_day") and "opus" in self.model)
        if isinstance(util, (int, float)) and util >= thr and opus_window and models.family(self.model) in ("opus", "fable") \
                and target and target != self.model:
            try:
                self.switch_model(target, by="limit-guard")
            except Exception as e:  # noqa: BLE001
                self._log({"type": "m0nster/warn", "text": f"limit-guard downshift failed: {e}"})

    # --- readers
    def _read_err(self) -> None:
        assert self.proc and self.proc.stderr
        for line in self.proc.stderr:
            if line.strip():
                self._log({"type": "m0nster/stderr", "text": line.rstrip()[:2000]})

    def _read(self) -> None:
        assert self.proc and self.proc.stdout
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                self._log({"type": "m0nster/raw", "text": line[:2000]})
                continue
            t, st = obj.get("type"), obj.get("subtype")
            if t == "control_response":
                r = obj.get("response") or {}
                slot = self.pending.pop(r.get("request_id"), None)
                if slot:
                    slot["result"] = r
                    slot["event"].set()
                continue
            if t == "control_request":
                req = obj.get("request") or {}
                if req.get("subtype") == "can_use_tool":
                    threading.Thread(target=self._can_use_tool, args=(obj.get("request_id"), req),
                                     daemon=True).start()
                else:
                    self._answer(obj.get("request_id"), error=f"unsupported control request {req.get('subtype')}")
                continue
            if t == "control_cancel_request":
                aid = self.perm_waits.pop(obj.get("request_id"), None)
                if aid:
                    state.decide(self.eng, aid, False, "cli-cancelled")
                continue
            self._log(obj)
            if t == "system" and st == "init":
                self.claude_session = obj.get("session_id")
                self.model = obj.get("model") or self.model
                db.update(self.eng, "missions", "id", self.id, {"claude_session": self.claude_session,
                                                               "model": self.model})
                events.emit(self.eng, "mission.init", f"Mission {self.id} running on {self.model} "
                            f"(permission mode {obj.get('permissionMode')})", actor="mission")
            elif t == "rate_limit_event":
                self._rate_limit(obj.get("rate_limit_info") or {})
            elif t == "assistant" and not obj.get("parent_tool_use_id"):
                for c in (obj.get("message") or {}).get("content") or []:
                    if c.get("type") == "tool_use":
                        events.emit(self.eng, "mission.tool", f"[{self.id}] {c.get('name')}: "
                                    f"{truncate(json.dumps(c.get('input'), default=str), 200)}", actor="mission")
            elif t == "result":
                self.busy = False
                db.update(self.eng, "missions", "id", self.id, {
                    "cost_usd": obj.get("total_cost_usd"), "turns": obj.get("num_turns"),
                    "summary": truncate(str(obj.get("result") or ""), 4000), "status": "idle"})
                if obj.get("modelUsage"):
                    db.meta_set(self.eng, f"model_usage:{self.id}", json.dumps(obj["modelUsage"]))
                events.emit(self.eng, "mission.done", f"Mission {self.id} turn finished ({obj.get('num_turns')} "
                            f"turns, {obj.get('subtype')}): {truncate(str(obj.get('result') or ''), 160)}",
                            actor="mission", level="success" if not obj.get("is_error") else "error")
        rc = self.proc.wait()
        self.busy = False
        db.update(self.eng, "missions", "id", self.id, {"status": "ended" if rc == 0 else f"exit {rc}", "ended": now()})
        self._log({"type": "m0nster/exit", "code": rc})
        for slot in list(self.pending.values()):
            slot["result"] = {"subtype": "error", "error": "mission exited"}
            slot["event"].set()


class MissionManager:
    def __init__(self, eng: Eng):
        self.eng = eng
        self.missions: dict[str, Mission] = {}

    def start(self, prompt: str, model: str | None = None, effort: str | None = None, agent: str | None = None,
              max_turns: int | None = None, budget: float | None = None, kind: str = "custom",
              permission_mode: str = "default") -> dict:
        cfg = config.load(self.eng)
        exe = find_claude(cfg)
        if not exe:
            raise RuntimeError("Claude Code CLI not found - install it and /login with your Claude plan")
        running = [m for m in self.missions.values() if m.alive()]
        cap = int(cfg.get("models", {}).get("max_missions", 2))
        if len(running) >= cap:
            raise RuntimeError(f"{len(running)} missions already running (limit {cap}; Model Studio > max missions)")
        mid = new_id("M", 3)
        argv = [exe, "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
                "--permission-prompt-tool", "stdio", "--permission-mode", permission_mode,
                "--name", f"M0NSTER mission {mid}",
                "--allowedTools", "Bash(m0n *)", "Read", "Grep", "Glob", "WebSearch", "mcp__plugin_m0nster_m0nster"]
        argv += base_args(self.eng, cfg, model, effort)
        if agent:
            argv += ["--agent", agent]
        if max_turns:
            argv += ["--max-turns", str(int(max_turns))]
        if budget:
            argv += ["--max-budget-usd", str(float(budget))]
        used = model or cfg.get("models", {}).get("roles", {}).get("main", "default")
        db.insert(self.eng, "missions", {"id": mid, "ts": now(), "kind": kind, "prompt": prompt[:4000], "model": used,
                                         "effort": effort or "", "status": "starting", "agent": agent or "",
                                         "log_path": str(self.eng.missions / f"{mid}.jsonl")})
        m = Mission(self.eng, mid, argv, prompt, used)
        self.missions[mid] = m
        m.start()
        audit.append(self.eng, "operator", "mission.start", {"mission": mid, "kind": kind, "model": used,
                                                             "agent": agent or ""})
        events.emit(self.eng, "mission.start", f"Mission {mid} launched ({kind}) on {used}: {truncate(prompt, 120)}",
                    actor="operator")
        return {"id": mid, "model": used, "argv": argv[1:]}

    def get(self, mid: str) -> Mission:
        m = self.missions.get(mid)
        if not m:
            raise KeyError(f"mission {mid} is not running in this daemon")
        return m

    def switch_all(self, model: str, by: str = "operator") -> list[dict]:
        out = []
        for m in self.missions.values():
            if m.alive():
                try:
                    out.append({"id": m.id, **m.switch_model(model, by=by)})
                except Exception as e:  # noqa: BLE001
                    out.append({"id": m.id, "ok": False, "error": str(e)})
        return out

    def stop_all(self) -> None:
        for m in self.missions.values():
            try:
                m.stop()
            except Exception:  # noqa: BLE001
                pass


MISSION_PROMPTS = {
    "hunt": ("Run the M0NSTER hunt loop on this engagement (/m0nster:hunt). Read the brief, respect the scope lock, "
             "work the ranked attack surface, and only report findings backed by sealed CONFIRMED verdicts."),
    "recon": "Run /m0nster:recon: map the in-scope attack surface through the gate and rank it. No exploitation.",
    "validate": ("Run /m0nster:validate on every candidate finding: re-run its controlled experiment, try to "
                 "disprove it, and update statuses. Never upgrade without a sealed CONFIRMED verdict."),
    "retest": "Run /m0nster:retest on findings marked resolved and record fixed/not-fixed verdicts.",
    "report": "Run /m0nster:report for every finding in 'ready' status and stop for human sign-off.",
    "ledger": "Run /m0nster:ledger: review closed ground and reopen entries whose conditions changed.",
}


# ---------------------------------------------------------------- PTY terminal
class Terminal:
    """Interactive `claude` inside a pseudo-terminal for the dashboard (POSIX)."""

    def __init__(self, argv: list[str], cwd: str, env: dict, cols: int = 120, rows: int = 34):
        import pty
        self.master, slave = pty.openpty()
        self.resize(cols, rows)
        env = dict(env)
        env.setdefault("TERM", "xterm-256color")
        env.setdefault("COLORTERM", "truecolor")
        self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, cwd=cwd, env=env,
                                     start_new_session=True, close_fds=True)
        os.close(slave)
        os.set_blocking(self.master, False)
        self.created = now()
        self.model = ""
        self.scrollback: list[bytes] = []

    def resize(self, cols: int, rows: int) -> None:
        import fcntl
        import struct
        import termios
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", max(rows, 5), max(cols, 20), 0, 0))

    def write(self, data: bytes) -> None:
        os.write(self.master, data)

    def switch_model(self, model: str) -> None:
        """Type `/model <x>` into the running interactive session."""
        self.write(b"\x15" + models.live_switch_line(model).encode() + b"\r")

    def read(self) -> bytes:
        try:
            return os.read(self.master, 65536)
        except (BlockingIOError, OSError):
            return b""

    def alive(self) -> bool:
        return self.proc.poll() is None

    def close(self) -> None:
        try:
            self.proc.terminate()
        except OSError:
            pass
        try:
            os.close(self.master)
        except OSError:
            pass
