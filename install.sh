#!/usr/bin/env bash
# M0NSTER installer for Linux, macOS and WSL2.
#
#   ./install.sh               check this machine, put `m0n` on your PATH, install the Claude Code plugin
#   ./install.sh --no-plugin   skip the plugin (use `m0n claude`, which loads it with --plugin-dir)
#   ./install.sh --extras      also install the optional Python extras (TLS interception, browser validation)
#
# Nothing here touches your Claude login. The plugin is installed with the official
# `claude plugin` commands and runs on whatever plan you are logged in with.
set -euo pipefail

ROOT="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${M0NSTER_BIN_DIR:-$HOME/.local/bin}"
WITH_PLUGIN=1
WITH_EXTRAS=0

for arg in "$@"; do
  case "$arg" in
    --no-plugin) WITH_PLUGIN=0 ;;
    --extras) WITH_EXTRAS=1 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done

if [ -t 1 ]; then V=$'\033[1;35m'; A=$'\033[33m'; G=$'\033[32m'; R=$'\033[31m'; X=$'\033[0m'; else V=; A=; G=; R=; X=; fi
step() { printf '%s==>%s %s\n' "$V" "$X" "$*"; }
ok()   { printf '    %sok%s %s\n' "$G" "$X" "$*"; }
note() { printf '    %s!%s  %s\n' "$A" "$X" "$*"; }
fail() { printf '    %sx%s  %s\n' "$R" "$X" "$*" >&2; exit 1; }

step "Python 3.10 or newer"
PY="${M0NSTER_PYTHON:-}"
if [ -z "$PY" ]; then
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1 &&
       "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
      PY="$cand"; break
    fi
  done
fi
[ -n "$PY" ] || fail "Python 3.10+ not found. Install it, or point M0NSTER_PYTHON at one."
ok "$("$PY" -c 'import sys; print("Python", sys.version.split()[0])') ($(command -v "$PY"))"

step "The m0n command"
chmod +x "$ROOT/bin/m0n" "$ROOT/hooks/m0n-hook"
mkdir -p "$BIN_DIR"
ln -sf "$ROOT/bin/m0n" "$BIN_DIR/m0n"
ok "linked $BIN_DIR/m0n -> $ROOT/bin/m0n"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) note "$BIN_DIR is not on your PATH. Add this to your shell profile:  export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac

step "OS sandbox (the cage below the model)"
case "$(uname -s)" in
  Linux)
    missing=""
    command -v bwrap >/dev/null 2>&1 || missing="$missing bubblewrap"
    command -v socat >/dev/null 2>&1 || missing="$missing socat"
    if [ -z "$missing" ]; then ok "bubblewrap and socat found"
    else note "missing:$missing. Install them (Debian/Ubuntu: sudo apt-get install bubblewrap socat). Without them M0NSTER runs in hook mode."
    fi ;;
  Darwin) ok "macOS uses the built-in Seatbelt sandbox" ;;
  *) note "unknown platform: M0NSTER will run in hook mode" ;;
esac

if [ "$WITH_EXTRAS" = 1 ]; then
  step "Optional Python extras"
  if "$PY" -m pip install --user --quiet "cryptography>=42" "playwright>=1.45" "cvss>=3.1"; then
    ok "cryptography, playwright and cvss installed"
    "$PY" -m playwright install chromium >/dev/null 2>&1 && ok "Chromium for xss-browser and session capture" ||
      note "run '$PY -m playwright install chromium' to enable browser validation"
  else
    note "pip refused (externally managed Python?). Use a virtualenv or pipx: pip install cryptography playwright cvss"
  fi
fi

step "Claude Code"
if command -v claude >/dev/null 2>&1; then
  ok "$(claude --version 2>/dev/null | head -1)"
  if [ -n "${ANTHROPIC_API_KEY:-}" ]; then
    note "ANTHROPIC_API_KEY is set in this shell. M0NSTER strips it from the sessions it starts so they use your"
    note "Pro or Max login, but a plain 'claude' you start yourself would bill the API key instead."
  fi
  if [ "$WITH_PLUGIN" = 1 ]; then
    claude plugin marketplace add "$ROOT" >/dev/null && ok "marketplace 'm0nster' registered"
    claude plugin install m0nster@m0nster >/dev/null && ok "plugin m0nster@m0nster installed (loads in place from $ROOT)"
  else
    note "plugin not installed: 'm0n claude' will load it from $ROOT with --plugin-dir"
  fi
else
  note "Claude Code not found. Install it (https://code.claude.com/docs/en/quickstart), run 'claude' once and /login"
  note "with your Pro or Max plan, then run this installer again to add the plugin."
fi

step "Machine check"
"$ROOT/bin/m0n" doctor || true

cat <<EOF

${V}M0NSTER is installed.${X} Start an engagement:

  m0n init ~/hunts/acme --program "Acme" --platform hackerone --handle <your-handle> --plan max5
  cd ~/hunts/acme && m0n up && m0n ui        # confirm the scope lock in the dashboard
  m0n claude                                  # then type /m0nster:hunt

EOF
