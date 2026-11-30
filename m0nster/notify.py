"""Operator notifications (APTS HO-015): Discord, Slack, Telegram, generic
webhook and e-mail. Bodies are redacted before they leave the machine. Channel
secrets live in .m0nster/secrets/notify.json (unreadable by the agent)."""
from __future__ import annotations

import json
import smtplib
import ssl
import urllib.request
from email.message import EmailMessage

from . import config, db
from .paths import Eng
from .redact import redact_text
from .util import now

ICONS = {"finding.confirmed": "🟢", "kill": "🛑", "health.halt": "🟠", "approval.pending": "🟡", "mission.done": "🔵"}


def _post(url: str, payload: dict, timeout: int = 8) -> None:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "M0NSTER-notify/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (operator-configured endpoint)
        r.read(200)


def send(eng: Eng, kind: str, title: str, body: str) -> list[str]:
    sec = config.load_secret(eng, "notify")
    text = redact_text(f"{ICONS.get(kind, '🔔')} M0NSTER · {title}\n{body}", pii=True)[:3500]
    done = []
    if sec.get("discord_webhook"):
        _post(sec["discord_webhook"], {"content": text[:1900], "username": "M0NSTER"})
        done.append("discord")
    if sec.get("slack_webhook"):
        _post(sec["slack_webhook"], {"text": text})
        done.append("slack")
    if sec.get("telegram_bot_token") and sec.get("telegram_chat_id"):
        _post(f"https://api.telegram.org/bot{sec['telegram_bot_token']}/sendMessage",
              {"chat_id": sec["telegram_chat_id"], "text": text[:4000], "disable_web_page_preview": True})
        done.append("telegram")
    if sec.get("webhook_url"):
        _post(sec["webhook_url"], {"kind": kind, "title": title, "body": text, "ts": now(),
                                   "engagement": config.load(eng).get("name")})
        done.append("webhook")
    em = sec.get("email") or {}
    if em.get("host") and em.get("to"):
        msg = EmailMessage()
        msg["Subject"] = f"[M0NSTER] {title}"[:200]
        msg["From"] = em.get("from") or em.get("user") or "m0nster@localhost"
        msg["To"] = em["to"]
        msg.set_content(text)
        with smtplib.SMTP(em["host"], int(em.get("port", 587)), timeout=10) as s:
            if em.get("starttls", True):
                s.starttls(context=ssl.create_default_context())
            if em.get("user"):
                s.login(em["user"], em.get("password", ""))
            s.send_message(msg)
        done.append("email")
    return done


def deliver_pending(eng: Eng, limit: int = 20) -> int:
    n = 0
    for row in db.all_(eng, "SELECT * FROM notifications WHERE status='pending' AND tries < 4 ORDER BY id LIMIT ?", (limit,)):
        try:
            chans = send(eng, row["kind"], row["title"], row["body"])
            db.update(eng, "notifications", "id", row["id"], {"status": "sent" if chans else "no-channel",
                                                               "tries": row["tries"] + 1})
            n += 1
        except Exception as e:  # noqa: BLE001
            db.update(eng, "notifications", "id", row["id"], {"tries": row["tries"] + 1, "error": str(e)[:300],
                                                               "status": "pending" if row["tries"] < 3 else "failed"})
    return n
