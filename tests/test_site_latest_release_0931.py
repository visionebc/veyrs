"""0.93.1: the download page lists the latest GitHub release (site/web/build_web.py)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "site"))
sys.path.insert(0, str(ROOT / "site" / "web"))
import build_web  # noqa: E402

DL = "https://github.com/visionebc/veyrs/releases/download/v1.2.3/"


def _answer(**over):
    data = {"tag_name": "v1.2.3", "published_at": "2026-12-20T04:39:20Z", "assets": [
        {"name": "veyrs-setup.sh", "size": 51234, "browser_download_url": DL + "veyrs-setup.sh"},
        {"name": "SHA256SUMS", "size": 300, "browser_download_url": DL + "SHA256SUMS"},
        {"name": "veyrs-1.2.3-src.tar.gz", "size": 12_345_678, "browser_download_url": DL + "veyrs-1.2.3-src.tar.gz"},
        {"name": "evil", "size": 1, "browser_download_url": "https://example.com/evil"},
        {"name": "other-tag", "size": 1, "browser_download_url": DL.replace("v1.2.3", "v9.9.9") + "other-tag"},
    ]}
    data.update(over)
    return data


def test_only_this_repositorys_assets_of_that_tag_are_kept():
    r = build_web.parse_release(_answer())
    assert r["tag"] == "v1.2.3" and r["date"] == "2026-12-20"
    assert [a["name"] for a in r["assets"]] == ["SHA256SUMS", "veyrs-1.2.3-src.tar.gz", "veyrs-setup.sh"]


def test_a_malformed_answer_gives_no_release():
    assert build_web.parse_release(_answer(tag_name='v1"><script>')) is None
    assert build_web.parse_release(_answer(assets=[])) is None
    assert build_web.parse_release({"message": "Not Found"}) is None
    assert build_web.parse_release([]) is None


def test_the_download_page_lists_the_release_and_falls_back_without_it(monkeypatch):
    monkeypatch.setattr(build_web, "LATEST_RELEASE", build_web.parse_release(_answer()))
    page = build_web.build_download()
    assert "<b>v1.2.3</b>, published on 2026-12-20" in page
    assert f'href="{DL}veyrs-setup.sh"' in page and "12.3 MB" in page and "51 kB" in page
    assert 'href="https://github.com/visionebc/veyrs/releases/tag/v1.2.3"' in page
    monkeypatch.setattr(build_web, "LATEST_RELEASE", None)
    page = build_web.build_download()
    assert "Latest release" not in page and build_web.RELEASES_URL in page
