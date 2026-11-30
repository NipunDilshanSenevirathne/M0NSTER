"""Locate the engagement workspace and every path inside it."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parent
PLUGIN_ROOT = PKG_ROOT.parent
DATA_DIR = PKG_ROOT / "data"
KNOWLEDGE_DIR = PKG_ROOT / "knowledge"
STATIC_DIR = PKG_ROOT / "web" / "static"
TEMPLATES_DIR = PLUGIN_ROOT / "templates"
MDIR = ".m0nster"
GLOBAL_HOME = Path(os.environ.get("M0NSTER_HOME", Path.home() / ".m0nster"))

# Paths a sandboxed agent must never write (and, for secrets, never read).
PROTECTED_WRITE = (
    "scope.lock.json",
    "engagement.json",
    "audit",
    "state",
    "evidence",
    "secrets",
    "sessions",
    "ca",
)
PROTECTED_READ = ("secrets", "sessions", "ca/ca.key")


@dataclass(frozen=True)
class Eng:
    root: Path

    @property
    def m(self) -> Path:
        return self.root / MDIR

    @property
    def config(self) -> Path:
        return self.m / "engagement.json"

    @property
    def db(self) -> Path:
        return self.m / "m0nster.db"

    @property
    def lock(self) -> Path:
        return self.m / "scope.lock.json"

    @property
    def draft(self) -> Path:
        return self.m / "scope.draft.json"

    @property
    def review(self) -> Path:
        return self.m / "scope.review.md"

    @property
    def evidence(self) -> Path:
        return self.m / "evidence"

    @property
    def audit_dir(self) -> Path:
        return self.m / "audit"

    @property
    def audit_log(self) -> Path:
        return self.audit_dir / "audit.jsonl"

    @property
    def state(self) -> Path:
        return self.m / "state"

    @property
    def secrets(self) -> Path:
        return self.m / "secrets"

    @property
    def sessions(self) -> Path:
        return self.m / "sessions"

    @property
    def ca(self) -> Path:
        return self.m / "ca"

    @property
    def reports(self) -> Path:
        return self.m / "reports"

    @property
    def logs(self) -> Path:
        return self.m / "logs"

    @property
    def missions(self) -> Path:
        return self.m / "missions"

    @property
    def notes(self) -> Path:
        return self.root / "notes"

    @property
    def claude_settings(self) -> Path:
        return self.m / "claude-settings.json"

    def exists(self) -> bool:
        return self.config.exists()


def find_root(start: str | Path | None = None) -> Eng | None:
    env = os.environ.get("M0NSTER_ENGAGEMENT")
    if env and (Path(env) / MDIR / "engagement.json").exists():
        return Eng(Path(env).resolve())
    candidates = []
    if start:
        candidates.append(Path(start))
    if os.environ.get("CLAUDE_PROJECT_DIR"):
        candidates.append(Path(os.environ["CLAUDE_PROJECT_DIR"]))
    candidates.append(Path.cwd())
    for c in candidates:
        try:
            p = c.resolve()
        except OSError:
            continue
        for d in [p, *p.parents]:
            if (d / MDIR / "engagement.json").exists():
                return Eng(d)
    return None


def require_root(start: str | Path | None = None) -> Eng:
    eng = find_root(start)
    if eng is None:
        raise SystemExit(
            "m0n: no M0NSTER engagement here. Run `m0n init <name>` in an empty folder first."
        )
    return eng


def is_protected(path: str, eng: Eng | None, for_read: bool = False) -> bool:
    """True when `path` points inside a protected part of .m0nster/."""
    if not path:
        return False
    norm = path.replace("\\", "/")
    names = PROTECTED_READ if for_read else PROTECTED_WRITE
    if eng is not None:
        try:
            rel = Path(path).expanduser()
            if not rel.is_absolute():
                rel = (Path.cwd() / rel)
            rel = rel.resolve().relative_to(eng.m.resolve()).as_posix()
            return any(rel == n or rel.startswith(n + "/") for n in names)
        except (ValueError, OSError):
            pass
    for n in names:
        if f"{MDIR}/{n}" in norm:
            return True
    return False
