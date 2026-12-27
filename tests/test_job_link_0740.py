"""0.74.0: an action still running links to its job; durations under a second (owner request)."""
from pathlib import Path

APP = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()


def _fn(start: str, end: str) -> str:
    i = APP.index(start)
    return APP[i:APP.index(end, i)]


def test_a_running_job_shows_a_link_to_itself_and_drops_it_when_done():
    wait = _fn("async function awaitJob(job)", "async function api(")
    assert "'#/jobs?id=' + encodeURIComponent(job.job_id)" in wait
    assert "sticky: true" in wait
    # Shown only while queued/running, and removed whatever the outcome.
    assert wait.index("if (!note && Date.now() - t0 > 1000)") > wait.index("j.status === 'running'")
    assert "finally { if (note) note.remove(); }" in wait


def test_a_sticky_toast_does_not_fade_and_is_returned():
    t = _fn("function toast(msg, kind = '', link = null)", "const ok  = ")
    assert t.index("if (link && link.sticky) return el;") < t.index("arm();")
    assert "esc(link.href)" in t


def test_the_jobs_page_opens_one_job_by_id():
    page = _fn("route('jobs',", "/* ── Vulnerabilities")
    assert "params.get('id')" in page
    assert "get('/background-jobs/' + encodeURIComponent(one))" in page


def test_durations_under_a_second_are_not_zero():
    span = _fn("function fmtSpan(a, b)", "route('jobs',")
    assert "if (ms < 1000) return ms + ' ms';" in span
    assert span.index("ms < 1000") < span.index("Math.round(ms / 1000)")


def test_only_one_menu_entry_is_called_jobs():
    assert APP.count("label: 'Jobs'") == 1
    assert "label: 'Module jobs', q: { tab: 'jobs' }" in APP
