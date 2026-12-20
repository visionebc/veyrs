"""0.87.4: Audit Log is the first entry of the Reporting menu group."""
import re
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "frontend" / "console" / "app.js"


def test_audit_log_is_the_first_reporting_item():
    src = APP.read_text()
    block = src[src.index("{ group: 'Reporting'"):]
    block = block[:block.index("] },")]
    paths = re.findall(r"\{ path: '([a-z-]+)'", block)
    assert paths[0] == "audit", paths
