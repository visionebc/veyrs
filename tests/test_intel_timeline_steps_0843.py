"""0.84.3: the exploitability timeline is ordered steps, every mark styled."""
import re
from pathlib import Path

MOD = Path(__file__).resolve().parents[1] / "frontend" / "console" / "modules"


def test_every_timeline_class_has_a_css_rule():
    js = (MOD / "intel_plus.js").read_text(encoding="utf-8")
    css = (MOD / "intel_plus.css").read_text(encoding="utf-8")
    used = set(re.findall(r"\b(ip-(?:step[\w-]*|steps|gap|milestone))\b", js))
    used |= {"ip-lane-" + lane for lane in ("exploit", "epss", "fix", "finding")}
    assert {"ip-steps", "ip-step", "ip-step-dot", "ip-gap"} <= used
    missing = sorted(c for c in used if not re.search(r"\." + re.escape(c) + r"\b", css))
    assert not missing, missing


def test_the_proportional_svg_axis_is_gone():
    js = (MOD / "intel_plus.js").read_text(encoding="utf-8")
    assert "timelineSvg" not in js and "ip-timeline" not in js
    assert js.count("timelineSteps(tl.events)") == 4
