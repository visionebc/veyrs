#!/usr/bin/env python3
"""Telegram channel for veyrs-alert.sh: install as /etc/veyrs/alert-hook (0750 root).

veyrs-alert.sh calls the hook with the failed unit's name and pipes its last
journal lines on stdin. Settings live in /etc/veyrs/alert-telegram.env (0600):

    VEYRS_ALERT_TELEGRAM_TOKEN=<bot token>
    VEYRS_ALERT_TELEGRAM_CHATS=<chat id>[,<chat id>...]

Standard library only (database hosts carry no curl). `--test` sends one test
message. Exit status is non-zero when no chat accepted the message, so the
failure shows in the veyrs-alert@ unit's journal; veyrs-alert.sh ignores it.
"""
from __future__ import annotations

import json
import socket
import sys
import urllib.request

CONFIG = "/etc/veyrs/alert-telegram.env"
LIMIT = 3900  # Telegram caps a message at 4096 characters


def read_config(path: str = CONFIG) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                out[key.strip()] = value.strip().strip("'\"")
    return out


def build_text(unit: str, host: str, lines: str) -> str:
    head = f"VEYRS: {unit} FAILED on {host}\n\nLast journal lines:\n"
    tail = lines.strip()[-(LIMIT - len(head)):]
    return head + tail


def send(token: str, chat: str, text: str) -> bool:
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps({"chat_id": chat, "text": text,
                         "disable_web_page_preview": True}).encode(),
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return bool(json.load(resp).get("ok"))
    except Exception as exc:  # noqa: BLE001 - report and let the caller decide
        print(f"veyrs-alert-telegram: chat {chat}: {type(exc).__name__}", file=sys.stderr)
        return False


def main(argv: list[str]) -> int:
    host = socket.gethostname()
    if argv[1:2] == ["--test"]:
        text = f"VEYRS: alert channel test from {host}"
    else:
        unit = argv[1] if len(argv) > 1 else "unknown unit"
        text = build_text(unit, host, sys.stdin.read() if not sys.stdin.isatty() else "")
    cfg = read_config()
    token = cfg.get("VEYRS_ALERT_TELEGRAM_TOKEN", "")
    chats = [c for c in cfg.get("VEYRS_ALERT_TELEGRAM_CHATS", "").replace(" ", ",").split(",") if c]
    if not token or not chats:
        print(f"veyrs-alert-telegram: token or chats missing in {CONFIG}", file=sys.stderr)
        return 1
    sent = sum(send(token, chat, text) for chat in chats)
    return 0 if sent else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
