"""Optional Playwright integration (pip install playwright && playwright install chromium).

* validate_xss: deterministic XSS validator - CONFIRMED only when a payload
  actually executes in Chromium and carries the experiment's unique token.
  Every sub-request the page makes is scope-checked; out-of-scope ones are
  aborted before a socket opens.
* capture_session: a human logs in once in a REAL, headed browser (captchas,
  SSO, 2FA all work) and the session is stored in the vault. Headless cloud
  browsers get blocked; a real login is the single biggest quality jump for
  post-auth hunting (Thacker/JD hackbot lesson).
"""
from __future__ import annotations

from . import config, scope, vault
from .paths import Eng

HOOK = """
(() => {
  window.__m0n_hits = [];
  const rec = (kind, msg) => { try { window.__m0n_hits.push(kind + ':' + String(msg)); console.log('M0N-EXEC:' + kind + ':' + String(msg)); } catch (e) {} };
  for (const fn of ['alert', 'confirm', 'prompt', 'print']) {
    const orig = window[fn];
    window[fn] = function (m) { rec(fn, m); return fn === 'confirm' ? false : (fn === 'prompt' ? null : undefined); };
  }
})();
"""


def available() -> tuple[bool, str]:
    try:
        import playwright.sync_api  # noqa: F401
        return True, "playwright importable"
    except Exception as e:  # noqa: BLE001
        return False, f"playwright not installed ({e}); pip install playwright && playwright install chromium"


def _route_guard(eng: Eng, cfg: dict, blocked: list):
    def handler(route):
        url = route.request.url
        if url.startswith(("data:", "blob:", "about:")):
            return route.continue_()
        d = scope.decide(eng, cfg, url, resolve=False)
        if d.allowed and d.layer == "scope":
            return route.continue_()
        blocked.append(url[:200])
        return route.abort()
    return handler


def validate_xss(eng: Eng, url: str, token: str, session: str | None = None, wait_ms: int = 2500) -> dict:
    ok, why = available()
    if not ok:
        return {"error": why}
    cfg = config.load(eng)
    d = scope.decide(eng, cfg, url)
    if not d.allowed:
        return {"error": f"BLOCKED by cage: {d.reason}"}
    from playwright.sync_api import sync_playwright
    dialogs, consoles, blocked = [], [], []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            context = browser.new_context(ignore_https_errors=True)
            if session:
                s = vault.load(eng, session) or {}
                host = scope.split_target(url)[1]
                cookies = [{"name": c["name"], "value": c["value"], "domain": c.get("domain") or host,
                            "path": c.get("path") or "/"} for c in s.get("cookies", [])]
                if cookies:
                    context.add_cookies(cookies)
                if s.get("headers"):
                    context.set_extra_http_headers(s["headers"])
            context.add_init_script(HOOK)
            page = context.new_page()
            page.route("**/*", _route_guard(eng, cfg, blocked))
            page.on("dialog", lambda dlg: (dialogs.append(dlg.message), dlg.dismiss()))
            page.on("console", lambda msg: consoles.append(msg.text[:300]))
            try:
                page.goto(url, wait_until="load", timeout=20000)
            except Exception as e:  # noqa: BLE001
                consoles.append(f"navigation: {e}")
            page.wait_for_timeout(wait_ms)
            hits = page.evaluate("() => window.__m0n_hits || []")
            flag = page.evaluate(f"() => typeof window['{token}'] !== 'undefined'")
        finally:
            browser.close()
    signals = [h for h in hits if token in h] + [f"dialog:{m}" for m in dialogs if token in m] + \
              [c for c in consoles if token in c and c.startswith("M0N-EXEC")]
    if flag:
        signals.append(f"window.{token} was defined by the payload")
    return {"executed": bool(signals), "signal": signals[0] if signals else None, "dialogs": dialogs[:10],
            "console": consoles[:20], "blocked_subrequests": blocked[:20]}


def capture_session(eng: Eng, name: str, login_url: str, role: str = "", tenant: str = "") -> dict:
    ok, why = available()
    if not ok:
        raise RuntimeError(why)
    cfg = config.load(eng)
    d = scope.decide(eng, cfg, login_url)
    if not d.allowed:
        raise PermissionError(f"BLOCKED by cage: {d.reason}")
    from playwright.sync_api import sync_playwright
    tmp = eng.sessions / f".{name}.state.json"
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=False)
        context = browser.new_context()
        page = context.new_page()
        page.goto(login_url)
        print(f"\n  A real browser is open. Log in as '{name}' (solve captcha / SSO / 2FA as a human).")
        input("  When you are fully logged in, press ENTER here to store the session... ")
        context.storage_state(path=str(tmp))
        browser.close()
    data = vault.import_storage_state(eng, name, str(tmp), role=role, tenant=tenant)
    try:
        tmp.unlink()
    except OSError:
        pass
    return {"name": name, "cookies": len(data.get("cookies", []))}
