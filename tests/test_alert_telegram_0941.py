"""0.94.1 -- the Telegram alert hook builds a bounded message and reads its config."""
from __future__ import annotations

import importlib.util
import pathlib

HOOK = pathlib.Path(__file__).resolve().parents[1] / "infrastructure/backup/veyrs-alert-telegram.py"


def _load():
    spec = importlib.util.spec_from_file_location("veyrs_alert_telegram", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_message_names_the_unit_and_keeps_the_newest_lines_under_the_cap():
    mod = _load()
    lines = "\n".join(f"line {i}" for i in range(5000))
    text = mod.build_text("veyrs-pgdump.service", "veyrs-db-1", lines)
    assert text.startswith("VEYRS: veyrs-pgdump.service FAILED on veyrs-db-1")
    assert len(text) <= mod.LIMIT
    assert text.endswith("line 4999")


def test_the_config_strips_quotes_and_comments(tmp_path):
    mod = _load()
    cfg = tmp_path / "alert.env"
    cfg.write_text("# comment\nVEYRS_ALERT_TELEGRAM_TOKEN='abc:def'\nVEYRS_ALERT_TELEGRAM_CHATS=1, 2\n")
    got = mod.read_config(str(cfg))
    assert got["VEYRS_ALERT_TELEGRAM_TOKEN"] == "abc:def"
    assert got["VEYRS_ALERT_TELEGRAM_CHATS"] == "1, 2"


def test_the_hook_is_executable():
    assert HOOK.stat().st_mode & 0o111
