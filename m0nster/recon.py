"""Recon pipeline, executed by the gate daemon (outside the agent sandbox, so
DNS-dependent tools work) with every input and output filtered by the lock.

Uses ProjectDiscovery & community tools when installed (subfinder, dnsx, httpx,
katana, gau/waymore, naabu, nuclei, arjun) and falls back to pure-Python
equivalents through the gate (crt.sh, HTTP probing, JS endpoint mining)."""
from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import tempfile
from urllib.parse import urljoin, urlsplit

from . import config, events, fingerprint, graph, redact, scope
from .gate import get_gate, load_blob
from .paths import Eng
from .runner import augment, gate_env

JS_ENDPOINT = re.compile(r"""(?:"|'|`)((?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}[^"'`\s]{0,200}|/(?:api|v\d|graphql|rest|internal|admin|auth|oauth|user|account|upload|export|webhook)[^"'`\s<>]{0,150}|/[a-z0-9_\-]+(?:/[a-z0-9_\-{}.:]+){1,8}(?:\?[^"'`\s]{0,100})?)(?:"|'|`)""", re.I)
JS_SRC = re.compile(r"""<script[^>]+src=["']([^"']+\.js[^"']*)["']""", re.I)
STEPS = ["subdomains", "resolve", "probe", "crawl", "urls", "js", "params", "ports", "nuclei", "full"]


def _have(t: str) -> bool:
    return shutil.which(t) is not None


def _run(eng: Eng, argv: list[str], timeout: int = 900, stdin: str | None = None) -> str:
    cfg = config.load(eng)
    try:
        p = subprocess.run(augment(argv, cfg), input=stdin, capture_output=True, text=True, timeout=timeout,
                           env=gate_env(cfg))
        return p.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"__error__ {e}"


def _in_scope_hosts(eng: Eng, cfg: dict, hosts: list[str]) -> list[str]:
    ok = []
    for h in hosts:
        h = h.strip().lower().rstrip(".")
        if h and scope.decide(eng, cfg, "https://" + h, resolve=False).allowed:
            ok.append(h)
    return sorted(set(ok))


def subdomains(eng: Eng, domain: str) -> dict:
    cfg = config.load(eng)
    found: set[str] = set()
    src = []
    if _have("subfinder"):
        out = _run(eng, ["subfinder", "-d", domain, "-silent", "-all"], 900)
        found |= {l.strip() for l in out.splitlines() if scope.looks_host(l.strip())}
        src.append("subfinder")
    g = get_gate(eng)
    r = g.probe("GET", f"https://crt.sh/?q=%25.{domain}&output=json", label="recon:crt.sh", actor="recon")
    op = r["op"]
    if op.get("status") == 200:
        try:
            data = json.loads(fingerprint.body_text(op.get("resp_headers"), load_blob(eng, op.get("resp_body_sha"))))
            for row in data:
                for n in str(row.get("name_value", "")).split("\n"):
                    n = n.strip().lstrip("*.").lower()
                    if n.endswith(domain):
                        found.add(n)
            src.append("crt.sh")
        except ValueError:
            pass
    allowed = _in_scope_hosts(eng, cfg, list(found))
    for h in found:
        graph.add_url(eng, "https://" + h, "recon-subdomains", cfg=cfg)
    events.emit(eng, "recon", f"subdomains {domain}: {len(found)} found ({len(allowed)} in scope) via {', '.join(src)}",
                actor="recon")
    return {"domain": domain, "found": len(found), "in_scope": allowed[:500], "sources": src}


def resolve(eng: Eng, hosts: list[str]) -> dict:
    cfg = config.load(eng)
    res, internal = {}, []
    for h in _in_scope_hosts(eng, cfg, hosts)[:2000]:
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP)})
        except OSError:
            continue
        res[h] = ips
        if any(scope.is_internal(scope.parse_ip(ip)) for ip in ips if scope.parse_ip(ip)):
            internal.append(h)
    return {"resolved": res, "internal_resolving": internal,
            "note": "hosts resolving to internal ranges are refused by the gate unless that range is in scope"}


def probe(eng: Eng, hosts: list[str]) -> dict:
    cfg = config.load(eng)
    hosts = _in_scope_hosts(eng, cfg, hosts)[:3000]
    live = []
    if _have("httpx") and hosts:
        out = _run(eng, ["httpx", "-silent", "-json", "-title", "-tech-detect", "-status-code", "-web-server", "-cdn",
                         "-no-color"], 1800, stdin="\n".join(hosts))
        graph.import_output(eng, "httpx", out)
        for line in out.splitlines():
            try:
                o = json.loads(line)
                live.append({"url": o.get("url"), "status": o.get("status_code") or o.get("status-code"),
                             "title": o.get("title"), "tech": o.get("tech")})
            except ValueError:
                continue
    else:
        g = get_gate(eng)
        for h in hosts[:300]:
            for scheme in ("https", "http"):
                r = g.probe("GET", f"{scheme}://{h}/", label="recon:probe", actor="recon")["op"]
                if r.get("status"):
                    m = re.search(r"<title[^>]*>(.*?)</title>", r.get("preview") or "", re.I | re.S)
                    title = (m.group(1).strip()[:120] if m else "")
                    graph.add_url(eng, f"{scheme}://{h}/", "recon-probe", {"status": r["status"], "title": title}, cfg)
                    live.append({"url": f"{scheme}://{h}/", "status": r["status"], "title": title,
                                 "server": (r.get("telltale") or {}).get("server")})
                    break
    events.emit(eng, "recon", f"probe: {len(live)} live of {len(hosts)} hosts", actor="recon")
    return {"live": live}


def crawl(eng: Eng, urls: list[str], depth: int = 2) -> dict:
    cfg = config.load(eng)
    urls = [u for u in urls if scope.decide(eng, cfg, u, resolve=False).allowed][:200]
    n = 0
    if _have("katana") and urls:
        out = _run(eng, ["katana", "-silent", "-jsonl", "-d", str(depth), "-jc", "-kf", "all", "-fs", "rdn"], 1800,
                   stdin="\n".join(urls))
        n = graph.import_output(eng, "katana", out)["assets"]
    else:
        g = get_gate(eng)
        for u in urls[:50]:
            r = g.probe("GET", u, label="recon:crawl", actor="recon")["op"]
            body = fingerprint.body_text(r.get("resp_headers"), load_blob(eng, r.get("resp_body_sha")))
            for href in re.findall(r"""(?:href|src|action)=["']([^"'#]+)""", body)[:400]:
                full = urljoin(u, href)
                if scope.decide(eng, cfg, full, resolve=False).allowed:
                    graph.add_url(eng, full, "recon-crawl", cfg=cfg)
                    n += 1
    return {"endpoints_added": n}


def urls(eng: Eng, domain: str) -> dict:
    cfg = config.load(eng)
    found = []
    if _have("gau"):
        found += _run(eng, ["gau", "--subs", domain], 1200).splitlines()
    elif _have("waymore"):
        tmp = tempfile.mkdtemp()
        _run(eng, ["waymore", "-i", domain, "-mode", "U", "-oU", f"{tmp}/urls.txt"], 1800)
        try:
            found += open(f"{tmp}/urls.txt").read().splitlines()
        except OSError:
            pass
    else:
        g = get_gate(eng)
        r = g.probe("GET", f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=txt&fl=original&collapse=urlkey&limit=5000",
                    label="recon:wayback", actor="recon")["op"]
        found += fingerprint.body_text(r.get("resp_headers"), load_blob(eng, r.get("resp_body_sha"))).splitlines()
    keep = [u.strip() for u in found if u.startswith("http") and not graph.STATIC_RE.search(u)
            and scope.decide(eng, cfg, u.strip(), resolve=False).allowed]
    for u in keep[:20000]:
        graph.add_url(eng, u, "recon-archive", cfg=cfg)
    interesting = [u for u in keep if re.search(r"[?&](url|redirect|next|return|callback|dest|file|path|id|uid|"
                                                 r"token|template|lang|q|search)=", u, re.I)]
    return {"archived_urls": len(found), "in_scope": len(keep), "interesting_params": interesting[:200]}


def js(eng: Eng, pages: list[str]) -> dict:
    cfg = config.load(eng)
    g = get_gate(eng)
    js_urls, endpoints, secrets_ = set(), set(), []
    for p in pages[:60]:
        if not scope.decide(eng, cfg, p, resolve=False).allowed:
            continue
        r = g.probe("GET", p, label="recon:js-page", actor="recon")["op"]
        body = fingerprint.body_text(r.get("resp_headers"), load_blob(eng, r.get("resp_body_sha")))
        for s in JS_SRC.findall(body):
            js_urls.add(urljoin(p, s))
        if p.endswith(".js"):
            js_urls.add(p)
    for ju in list(js_urls)[:150]:
        if not scope.decide(eng, cfg, ju, resolve=False).allowed:
            continue
        r = g.probe("GET", ju, label="recon:js", actor="recon")["op"]
        body = fingerprint.body_text(r.get("resp_headers"), load_blob(eng, r.get("resp_body_sha")))
        graph.upsert_asset(eng, "js", ju, None, {"size": len(body)}, "recon-js", cfg)
        for m in JS_ENDPOINT.findall(body):
            full = urljoin(ju, m) if m.startswith("/") else m
            if full.startswith("//"):
                full = "https:" + full
            endpoints.add(full)
        for s in redact.scan_secrets(body):
            secrets_.append({"js": ju, **s})
        if "sourceMappingURL" in body:
            secrets_.append({"js": ju, "type": "source-map-reference", "preview": "sourceMappingURL present"})
    inscope = [e for e in endpoints if scope.decide(eng, cfg, e, resolve=False).allowed]
    for e in inscope[:3000]:
        graph.add_url(eng, e, "recon-js", cfg=cfg)
    events.emit(eng, "recon", f"js: {len(js_urls)} bundles, {len(endpoints)} endpoints ({len(inscope)} in scope), "
                f"{len(secrets_)} secret-shaped hits", actor="recon")
    return {"bundles": len(js_urls), "endpoints_in_scope": sorted(inscope)[:400], "secret_hints": secrets_[:50]}


def params(eng: Eng, url: str) -> dict:
    cfg = config.load(eng)
    if not scope.decide(eng, cfg, url, resolve=False).allowed:
        return {"error": "out of scope"}
    if _have("arjun"):
        tmp = tempfile.mktemp(suffix=".json")
        _run(eng, ["arjun", "-u", url, "-oJ", tmp, "--stable"], 1200)
        try:
            return {"arjun": json.load(open(tmp))}
        except (OSError, ValueError):
            pass
    return {"note": "install arjun or x8 for parameter mining; meanwhile use `m0n exp param-read`"}


def ports(eng: Eng, hosts: list[str]) -> dict:
    cfg = config.load(eng)
    if not cfg.get("rules", {}).get("allow_port_scan", True):
        return {"error": "port scanning disabled by the RoE"}
    hosts = _in_scope_hosts(eng, cfg, hosts)[:500]
    if not _have("naabu"):
        return {"error": "naabu not installed"}
    out = _run(eng, ["naabu", "-silent", "-json", "-top-ports", "100"], 1800, stdin="\n".join(hosts))
    graph.import_output(eng, "naabu", out)
    return {"services": out.count("\n")}


def nuclei(eng: Eng, targets: list[str], tags: str = "exposure,misconfig,tech,takeover,token,default-login") -> dict:
    cfg = config.load(eng)
    targets = [t for t in targets if scope.decide(eng, cfg, t, resolve=False).allowed][:2000]
    if not _have("nuclei"):
        return {"error": "nuclei not installed"}
    args = ["nuclei", "-silent", "-jsonl", "-tags", tags]
    out = _run(eng, args, 3600, stdin="\n".join(targets))
    res = graph.import_output(eng, "nuclei", out)
    return {**res, "note": "nuclei hits are recorded as candidate FACTS. Validate each with an experiment."}


def run_step(eng: Eng, step: str, p: dict) -> dict:
    if step == "subdomains":
        return subdomains(eng, p["domain"])
    if step == "resolve":
        return resolve(eng, p.get("hosts") or [])
    if step == "probe":
        return probe(eng, p.get("hosts") or [])
    if step == "crawl":
        return crawl(eng, p.get("urls") or [], int(p.get("depth", 2)))
    if step == "urls":
        return urls(eng, p["domain"])
    if step == "js":
        return js(eng, p.get("urls") or [])
    if step == "params":
        return params(eng, p["url"])
    if step == "ports":
        return ports(eng, p.get("hosts") or [])
    if step == "nuclei":
        return nuclei(eng, p.get("urls") or [], p.get("tags") or "exposure,misconfig,tech,takeover,token")
    if step == "full":
        d = p["domain"]
        out = {"subdomains": subdomains(eng, d)}
        hosts = out["subdomains"]["in_scope"] or [d]
        out["probe"] = probe(eng, hosts)
        live = [x["url"] for x in out["probe"]["live"] if x.get("url")]
        out["urls"] = urls(eng, d)
        out["js"] = js(eng, live[:40])
        out["crawl"] = crawl(eng, live[:40])
        out["rank"] = graph.rank(eng, 20)
        return out
    raise ValueError(f"unknown recon step {step}; steps: {STEPS}")


def _hostname(u: str) -> str:
    return urlsplit(u if "://" in u else "https://" + u).hostname or ""
