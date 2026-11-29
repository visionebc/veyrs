"""Secrets exposure: the built-in rule set and the bounded native scanner (pure, no API).

No secret-shaped literal is committed: every positive value is generated at
run time by `make()`, so the repository itself never trips a scanner.
"""
from __future__ import annotations

import base64
import gzip
import io
import json
import random
import string
import tarfile
import zipfile

import pytest

from veyrs.features.secrets_exposure import guidance, rules, scanner
from veyrs.services import secret_mask

_RNG = random.SystemRandom()
_UP = "ABCDEFGHJKLMNPQRSTUVWYZ23456789"            # no X: "xxxx" is a placeholder marker
_ALNUM = "abcdefghijkmnopqrstuvwyzABCDEFGHJKLMNPQRSTUVWYZ23456789"


def _r(alphabet: str, n: int) -> str:
    while True:
        value = "".join(_RNG.choice(alphabet) for _ in range(n))
        if not rules.is_placeholder(value):
            return value


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def make(kind: str) -> tuple[str, str]:
    """(secret value, a text line carrying it) for one rule id."""
    if kind == "aws_access_key_id":
        v = "AKIA" + _r(_UP, 16)
        return v, f"aws_access_key_id = {v}"
    if kind == "aws_secret_access_key":
        v = _r(_ALNUM + "/+", 40)
        return v, f"aws_secret_access_key = {v}"
    if kind == "gcp_service_account_key":
        v = _r("0123456789abcdef", 40)
        return v, json.dumps({"type": "service_account", "project_id": "acme", "private_key_id": v,
                              "client_email": "svc@acme.iam.gserviceaccount.com"})
    if kind == "gcp_api_key":
        v = "AIza" + _r(_ALNUM + "_-", 35)
        return v, f'key: "{v}"'
    if kind == "azure_storage_connection_string":
        v = _r(_ALNUM + "+/", 86) + "=="
        return v, f"DefaultEndpointsProtocol=https;AccountName=acmestore;AccountKey={v};EndpointSuffix=core.windows.net"
    if kind == "azure_sas_token":
        v = _r(_ALNUM, 44)
        return v, f"https://acme.blob.core.windows.net/c/f?sv=2022-11-02&ss=b&sp=rl&se=2030-01-01&sig={v}"
    if kind == "github_token":
        v = "ghp_" + _r(_ALNUM, 36)
        return v, f"GITHUB_TOKEN={v}"
    if kind == "github_fine_grained_pat":
        v = "github_pat_" + _r(_ALNUM + "_", 82)
        return v, f"token: {v}"
    if kind == "gitlab_token":
        v = "glpat-" + _r(_ALNUM, 20)
        return v, f"GITLAB_TOKEN={v}"
    if kind == "slack_token":
        v = "xoxb-" + _r("0123456789", 12) + "-" + _r("0123456789", 12) + "-" + _r(_ALNUM, 24)
        return v, f"SLACK={v}"
    if kind == "slack_webhook":
        v = "https://hooks.slack.com/services/T" + _r(_UP, 8) + "/B" + _r(_UP, 8) + "/" + _r(_ALNUM, 24)
        return v, f"webhook = {v}"
    if kind == "stripe_key":
        v = "sk_live_" + _r(_ALNUM, 24)
        return v, f"STRIPE_KEY={v}"
    if kind == "private_key_pem":
        body = "\n".join(_r(_ALNUM + "+/", 64) for _ in range(3))
        v = f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----"
        return v, v
    if kind == "jwt":
        v = (_b64url({"alg": "HS256", "typ": "JWT"}) + "." + _b64url({"sub": _r(_ALNUM, 12), "iat": 1})
             + "." + _r(_ALNUM + "_-", 43))
        return v, f"Authorization: Bearer {v}"
    if kind == "database_url_password":
        v = _r(_ALNUM, 18)
        return v, f"DATABASE_URL=postgresql://app:{v}@db.internal:5432/app"
    if kind == "npm_auth_token":
        v = "npm_" + _r(_ALNUM, 36)
        return v, f"//registry.npmjs.org/:_authToken={v}"
    if kind == "pypirc_password":
        v = "pypi-" + _r(_ALNUM, 40)
        return v, f"[pypi]\nusername = __token__\npassword = {v}\n"
    if kind == "npm_auth_basic":
        v = base64.b64encode(("user:" + _r(_ALNUM, 16)).encode()).decode()
        return v, f"_auth={v}\n"
    if kind == "generic_high_entropy":
        v = _r(_ALNUM + "!@#", 32)
        return v, f'api_key = "{v}"'
    raise KeyError(kind)


FILENAME = {"pypirc_password": ".pypirc", "npm_auth_basic": ".npmrc"}


@pytest.mark.parametrize("rule_id", [r.id for r in rules.RULES])
def test_every_rule_detects_its_format_and_masks(rule_id):
    value, line = make(rule_id)
    text = f"# config\n\n{line}\n"
    hits = list(rules.scan_text(text, filename=FILENAME.get(rule_id, "settings.env")))
    match = [h for h in hits if h.rule_id == rule_id]
    assert match, (rule_id, [h.rule_id for h in hits])
    hit = match[0]
    assert hit.masked == secret_mask.describe(value, rule_id)
    assert value not in json.dumps(hit.__dict__)
    assert hit.line >= 3
    assert hit.masked["fingerprint"].startswith("v1:") and len(hit.masked["fingerprint"]) == 35


@pytest.mark.parametrize("text,filename", [
    ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "a.env"),            # the documented example key
    ("DATABASE_URL=postgres://app:${DB_PASSWORD}@db/app", "a.env"),
    ("DATABASE_URL=mysql://root:<password>@db/app", "a.env"),
    ('password = "changeme_changeme_changeme"', "a.py"),
    ('token = "aaaaaaaaaaaaaaaaaaaaaaaa"', "a.py"),
    ('api_key = "abcabcabcabcabcabcab"', "a.py"),                      # entropy below the threshold
    ("Authorization: Bearer eyJnotjson12345.eyJnotjson12345.signature123", "a.txt"),
    ("password = averylongbutplainvalue", "settings.ini"),               # .pypirc rule is file-bound
    ('aws_secret_access_key = "your_secret_access_key_goes_here_xxxxxxxx"', "a.env"),
])
def test_placeholders_examples_and_invalid_tokens_are_not_reported(text, filename):
    assert list(rules.scan_text(text, filename=filename)) == []


def test_entropy_rule_uses_the_threshold():
    assert rules.shannon_entropy("aaaa") == 0
    assert rules.shannon_entropy("abcd") == 2
    high = make("generic_high_entropy")[0]
    assert rules.shannon_entropy(high) >= rules.ENTROPY_THRESHOLD


def test_stripe_test_keys_are_low_and_overlaps_go_to_the_specific_rule():
    v = "sk_test_" + _r(_ALNUM, 24)
    hits = list(rules.scan_text(f'secret_key = "{v}"'))
    assert [(h.rule_id, h.severity) for h in hits] == [("stripe_key", "low")]


def test_preview_is_first4_last2_and_short_values_show_nothing():
    v = make("github_token")[0]
    assert secret_mask.preview(v) == f"{v[:4]}…{v[-2:]}"
    assert secret_mask.preview("short") == "…"
    assert secret_mask.fingerprint(v) == secret_mask.fingerprint(v)
    assert secret_mask.fingerprint(v) != secret_mask.fingerprint(v + "x")


def _zip(files: dict[str, bytes], compression=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_archives_are_scanned_with_member_paths():
    v, line = make("github_token")
    out = scanner.scan_bytes("src.zip", _zip({"app/config.env": f"a=1\n{line}\n".encode(),
                                               ".git/config": line.encode()}))
    assert [(h.path, h.archive_member, h.hit.line) for h in out.hits] == [("app/config.env", "src.zip", 2)]
    out2 = scanner.scan_bytes("src.tar.gz", _targz({"repo/.npmrc": make("npm_auth_token")[1].encode()}))
    assert [h.hit.rule_id for h in out2.hits] == ["npm_auth_token"]
    assert out2.files_scanned == 1


def test_nesting_depth_member_cap_ratio_size_and_binary_bounds():
    v, line = make("gitlab_token")
    inner = _zip({"deep.env": line.encode()})
    middle = _zip({"inner.zip": inner, "mid.env": line.encode()})
    outer = _zip({"middle.zip": middle})
    out = scanner.scan_bytes("outer.zip", outer)
    # outer -> middle (depth 1) is expanded; middle -> inner (depth 2) is not.
    assert [h.path for h in out.hits] == ["mid.env"]
    assert out.skipped["nested archive beyond depth limit"] == 1

    many = _zip({f"f{i}.txt": b"x" for i in range(5)})
    capped = scanner.scan_bytes("many.zip", many, scanner.Limits(max_members=3))
    assert capped.skipped["member count limit"] == 1 and capped.files_scanned == 3

    bomb = _zip({"zeros.txt": b"0" * (1024 * 1024)})
    assert scanner.scan_bytes("bomb.zip", bomb).skipped["compression ratio limit"] == 1

    big = _zip({"big.txt": b"y" * 4096}, compression=zipfile.ZIP_STORED)
    assert scanner.scan_bytes("big.zip", big, scanner.Limits(max_file_bytes=1024)).skipped[
        "file larger than the per-file limit"] == 1

    binary = scanner.scan_bytes("blob.bin", b"\x00\x01" + line.encode())
    assert binary.hits == [] and binary.skipped["binary file"] == 1

    gz_bomb = gzip.compress(b"0" * (2 * 1024 * 1024))
    assert scanner.scan_bytes("z.gz", gz_bomb).skipped["compression ratio limit"] == 1

    total = scanner.scan_bytes("t.zip", _zip({"a.txt": b"a" * 600, "b.txt": b"b" * 600},
                                             compression=zipfile.ZIP_STORED),
                               scanner.Limits(max_total_bytes=1000))
    assert total.stopped == "total size limit"


def test_tree_scan_skips_git_and_symlinks(tmp_path):
    v, line = make("slack_token")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(line)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text(f"x = 1\n{line}\n")
    (tmp_path / "link.py").symlink_to(tmp_path / "src" / "a.py")
    out = scanner.scan_tree(tmp_path)
    assert [(h.path, h.hit.line) for h in out.hits] == [("src/a.py", 2)]


def test_guidance_covers_every_rule_and_folds_other_tools_names():
    for rule in rules.RULES:
        g = guidance.for_type(rule.id)
        assert g["key"] != "generic" or rule.id == "generic_high_entropy"
        assert g["order"] == ["revoke", "rotate", "purge_history"]
    assert guidance.key_for("github-pat") == "github_token"
    assert guidance.key_for("aws-access-token") == "aws_access_key_id"
    assert guidance.key_for("PrivateKey") == "private_key_pem"
    assert guidance.key_for("something-else") == "generic"
