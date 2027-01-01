"""The judgement of the DNS review: each reason fires on what it is for, and ordinary traffic stays quiet."""
from __future__ import annotations

import datetime as dt
import random
import string

import pytest

from veyrs.features.dns_review import catalogue, engine
from veyrs.features.dns_review.engine import Context, Fold, Rule, analyze, machine_like, registrable

DAY = dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc).timestamp()
PC = "192.0.2.10"
OUT = "1.2.3.4"          # global, and allowed in this tree


def ask(fold: Fold, name: str, *, device: str = PC, n: int = 1, at: float = 0, every: float = 700.0, **kw) -> None:  # noqa: ANN003
    for i in range(n):
        fold.query(ts=DAY + at + i * every, device=device, name=name, **kw)


def codes(findings, subject: str | None = None) -> set[str]:  # noqa: ANN001
    return {r["code"] for f in findings if subject in (None, f.subject) for r in f.reasons}


def rnd(seed: int, n: int, alphabet: str = string.ascii_lowercase) -> str:
    r = random.Random(seed)
    return "".join(r.choice(alphabet) for _ in range(n))


# --------------------------------------------------------------------------
# names
# --------------------------------------------------------------------------
@pytest.mark.parametrize("name,base", [
    ("www.shop.example.co.uk", "example.co.uk"), ("a.b.example.com", "example.com"), ("example.com.mx", "example.com.mx"),
    ("example.com", "example.com"), ("printer", "printer"), ("me.duckdns.org", "me.duckdns.org")])
def test_registrable(name, base):
    assert registrable(name) == base


def test_machine_made_names_are_told_from_chosen_ones():
    made = [rnd(i, 16) + ".net" for i in range(200)] + [rnd(i, 14, string.ascii_lowercase + string.digits) + ".com"
                                                        for i in range(200)]
    assert sum(machine_like(d) >= 50 for d in made) / len(made) > 0.85
    chosen = """wikipedia.org stackoverflow.com booking.com deutschebahn.de tagesanzeiger.ch santander.com.mx
        mercadolibre.com ricardo.ch digitec.ch galaxus.ch postfinance.ch migrosbank.ch swisscom.ch sunrise.ch
        raiffeisen.ch comparis.ch homegate.ch autoscout24.ch lufthansa.com britishairways.com telefonica.es
        theguardian.com washingtonpost.com frankfurter-allgemeine.de corriere.it repubblica.it lemonde.fr
        electricitedefrance.fr credit-agricole.fr volkswagen.de siemens-energy.com schneider-electric.com
        thyssenkrupp.com bundesregierung.de europarl.europa.eu stackexchange.com squarespace.com wordpress.com
        hubspot.com mailchimp.com sendgrid.net zendesk.com freshworks.com typeform.com surveymonkey.com
        cloudflarestatus.com fontawesome.com bootstrapcdn.com jquery.com elasticsearch.org prometheus.io
        kubernetes.io openstreetmap.org duckduckgo.com protondrive.com onlyoffice.com libreoffice.org""".split()
    assert [d for d in chosen if machine_like(d) >= 50] == []


# --------------------------------------------------------------------------
# what must be found
# --------------------------------------------------------------------------
def test_known_services_and_what_a_block_changes():
    f = Fold()
    ask(f, "router7.teamviewer.com", n=41)
    ask(f, "check.torproject.org", n=2, device="192.0.2.11")
    ask(f, "pool.supportxmr.com", n=5, device="192.0.2.12", blocked=True)
    ask(f, "abc.ngrok-free.app", n=4, device="192.0.2.13")
    ask(f, "dns.google", n=1, device="192.0.2.14")
    found = {x.subject: x for x in analyze(f, Context())}
    tv = found["teamviewer.com"]
    assert (tv.device, tv.count, tv.blocked, tv.severity) == (PC, 41, 0, "medium")
    assert "TeamViewer" in engine.reason_text(tv.reasons[0])
    assert codes(found.values()) >= {"remote", "tor", "mining", "tunnel", "doh", "blocked"}
    assert found["supportxmr.com"].score == 30 and found["supportxmr.com"].severity == "low"     # 60 halved: nothing got out


def test_one_visit_to_a_web_page_is_less_than_a_program_in_use():
    f = Fold()
    ask(f, "www.anydesk.com")
    ask(f, "www.duckdns.org", n=9, device="192.0.2.11")         # the provider's own page
    ask(f, "my-host.duckdns.org", n=9, device="192.0.2.12")     # a name somebody made there
    found = {x.subject: x for x in analyze(f, Context())}
    assert found["anydesk.com"].score == 25 and set(found) == {"anydesk.com", "my-host.duckdns.org"}


def test_vpn_by_address_and_by_port():
    f = Fold()
    for ip, port in ((OUT, 443), ("1.2.3.5", 1194), ("1.2.3.6", 4500)):
        f.connection(first=DAY, last=DAY, count=3, src=f"192.0.2.{port % 100}", dst=ip, port=port)
    found = {x.device: x for x in analyze(f, Context(addresses={OUT: {"vpn": True, "hosting": True}, "1.2.3.5": {"vpn": True}}))}
    assert {d: (x.score, x.count) for d, x in found.items()} == {"192.0.2.43": (20, 3), "192.0.2.94": (45, 3)}


def test_a_tool_half_the_company_uses_is_not_an_alarm_per_device():
    f = Fold()
    for i in range(10):
        ask(f, "router.teamviewer.com", device=f"192.0.2.{i + 10}", n=5)
    found = analyze(f, Context())
    assert {x.severity for x in found} == {"low"} and "common" in codes(found)


def test_a_listed_name_half_the_company_uses_stays_visible_but_not_at_the_top():
    f = Fold()
    for i in range(10, 20):
        ask(f, "shop.hosting.example.org", device=f"192.0.2.{i}", n=2)
        ask(f, "only-one.example.net" if i == 10 else "www.wikipedia.org", device=f"192.0.2.{i}", n=2)
    found = analyze(f, Context(threats={"shop.hosting.example.org": ("hosting.example.org", "Feed X"),
                                        "only-one.example.net": ("only-one.example.net", "Feed X")}))
    assert {x.severity for x in found if x.subject == "hosting.example.org"} == {"medium"}
    assert [x.severity for x in found if x.subject == "only-one.example.net"] == ["high"]


def test_threat_list_vendor_verdict_and_own_list():
    f = Fold()
    ask(f, "login.evil.example.net")
    ask(f, "bad.example.org", threat="Botnet C&C", device="192.0.2.11")
    ask(f, "www.games.example.com", device="192.0.2.12")
    ctx = Context(threats={"login.evil.example.net": ("evil.example.net", "Feed X")},
                  rules=[Rule("deny", "games.example.com", reason="Policy 7")])
    found = {x.subject: x for x in analyze(f, ctx)}
    assert found["evil.example.net"].severity == "high" and "Feed X" in engine.reason_text(found["evil.example.net"].reasons[0])
    assert found["bad.example.org"].severity == "high" and found["games.example.com"].severity == "high"
    ctx.rules = [Rule("allow", "evil.example.net"), Rule("allow", "example.org", device="192.0.2.99"),
                 Rule("deny", "games.example.com", reason="Policy 7"), Rule("allow", "www.games.example.com")]
    f2 = Fold()
    ask(f2, "login.evil.example.net")
    ask(f2, "bad.example.org", threat="Botnet C&C")
    ask(f2, "www.games.example.com")
    assert [x.subject for x in analyze(f2, ctx)] == ["bad.example.org"]       # allowed, but for another device


def test_a_tunnel_is_found_by_shape():
    f = Fold()
    for i in range(400):
        ask(f, f"{rnd(i, 45, string.ascii_lowercase + string.digits)}.t.quiet-example.com", at=i * 3, qtype="TXT")
    (x,) = analyze(f, Context())
    assert (x.subject, x.severity) == ("tunnel:quiet-example.com", "high") and codes([x]) == {"tunnelling", "txt"}
    assert sum(r["points"] for r in x.reasons) == x.score       # the points add up to the score, always


def test_dga_and_many_failures():
    f = Fold()
    for i in range(40):
        ask(f, rnd(i, 15) + ".com", at=i, rcode="NXDOMAIN" if i else "NOERROR")
    ask(f, "www.wikipedia.org", n=5)
    (x,) = analyze(f, Context())
    assert (x.subject, x.severity) == ("dga", "high") and codes([x]) == {"dga", "dga_failed"}
    f = Fold()
    for i in range(120):
        ask(f, f"shop-number-{i}.com", rcode="NXDOMAIN")
    (x,) = analyze(f, Context())
    assert (x.subject, x.severity) == ("nxdomain", "medium")


def test_regular_beacon_to_a_new_domain():
    f = Fold()
    ask(f, "update.quiet-example.com", n=200, every=300)
    ctx = Context(day="2026-12-29", new_domains={"quiet-example.com"})
    (x,) = analyze(f, ctx)
    assert codes([x]) == {"beacon", "new"} and x.severity == "medium"
    f = Fold()                                 # a log with only the answers
    ask(f, "update.quiet-example.com", n=200, every=300, answer=True)
    assert codes(analyze(f, ctx)) == {"beacon", "new"}
    r = random.Random(1)
    f = Fold()
    for i in range(200):                       # a person: the same amount, no beat
        ask(f, "news.quiet-example.com", at=r.uniform(0, 80000))
    assert analyze(f, ctx) == []


def test_dns_that_goes_around_the_company():
    f = Fold()
    f.connection(first=DAY, last=DAY, count=9, src=PC, dst="8.8.8.8", port=53)
    f.connection(first=DAY, last=DAY, count=3, src="192.0.2.11", dst="1.1.1.1", port=853)
    f.connection(first=DAY, last=DAY, count=500, src="192.0.2.53", dst="9.9.9.9", port=53)      # the company's server
    for i in range(3):
        ask(f, "www.example.com", device=f"192.0.2.{20 + i}", server="192.0.2.53")
    ask(f, "www.example.com", device="192.0.2.30", server=OUT, on_the_wire=True)
    found = {(x.device, x.subject) for x in analyze(f, Context())}
    assert found == {(PC, "out:dns"), ("192.0.2.11", "out:doh"), ("192.0.2.30", "out:dns")}


def test_addresses_out_in_and_sign_in():
    info = {OUT: {"tor": True, "country": "XX"}, "1.2.3.5": {"vpn": True, "country": "CH"},
            "1.2.3.6": {"country": "XX"}, "1.2.3.7": {"hosting": True, "country": "CH"}}
    ctx = Context(addresses=info, countries={"XX": "we have no business there"})
    f = Fold()
    base = {"first": DAY, "last": DAY + 60}
    f.connection(**base, count=4, src=PC, dst=OUT, port=443)
    f.connection(**base, count=4, src=PC, dst="1.2.3.7", port=443)                     # hosting alone says nothing
    f.connection(**base, count=900, src="1.2.3.5", dst="192.0.2.80", port=443)          # a public web server
    f.connection(**base, count=9, src="1.2.3.6", dst="192.0.2.80", port=22, allowed=False)
    f.connection(**base, count=1, src=OUT, dst=None, host="vpn-gw", signin=True, user="alice")
    f.connection(**base, count=7, src=OUT, dst=None, host="vpn-gw", signin=True, user="bob", allowed=False)
    found = {(x.device, x.subject): x for x in analyze(f, ctx)}
    assert set(found) == {(PC, "out:tor"), (PC, "out:XX"), ("192.0.2.80", "in:vpn"), ("vpn-gw", "signin:tor")}
    assert found[PC, "out:tor"].severity == "high" and found["192.0.2.80", "in:vpn"].severity == "info"
    signin = found["vpn-gw", "signin:tor"]
    assert signin.severity == "high" and "alice" in engine.reason_text(signin.reasons[-1]) and signin.count == 1
    assert "we have no business there" in engine.reason_text(found[PC, "out:XX"].reasons[0])


def test_no_country_is_marked_by_the_product():
    f = Fold()
    f.connection(first=DAY, last=DAY, count=1, src=PC, dst=OUT, port=443)
    assert analyze(f, Context(addresses={OUT: {"country": "XX"}})) == []


# --------------------------------------------------------------------------
# what must stay quiet
# --------------------------------------------------------------------------
def test_ordinary_names_with_odd_shapes_are_quiet():
    """CDN, cloud, antivirus, block-list, telemetry, reverse and directory lookups: odd on purpose, and constant."""
    f = Fold()
    hexa = "0123456789abcdef"
    for i in range(300):
        x = rnd(i, 40, hexa)
        for name in (f"{x}.avqs.mcafee.com", f"{x}.sophosxl.net", f"d{x[:13]}.cloudfront.net", f"{x}.e5.sk",
                     f"r{i}---sn-4g5e{x[:4]}.googlevideo.com", f"{i % 250}.2.0.192.zen.spamhaus.org",
                     f"{x}.events.data.microsoft.com", f"{i % 250}.{i // 250}.0.192.in-addr.arpa",
                     f"_ldap._tcp.{x[:8]}.dc._msdcs.corp.local", f"{x[:12]}.s3.amazonaws.com"):
            ask(f, name, at=i * 280, rcode="NXDOMAIN" if i % 3 else "NOERROR")
        ask(f, rnd(i, 10), rcode="NXDOMAIN")                                        # the browser's own probes
        ask(f, "settings-win.data.microsoft.com", at=i * 280)                       # telemetry with a beat
        ask(f, f"www{i}.example.com.corp-example.ch", at=i, rcode="NXDOMAIN")       # the search suffix of the company
    assert analyze(f, Context(new_domains={"corp-example.ch"})) == []


def test_a_service_every_device_uses_is_no_tunnel_and_the_dns_server_no_suspect():
    f = Fold()
    for d in range(8):
        for i in range(150):
            ask(f, f"{rnd(d * 1000 + i, 32, string.ascii_lowercase)}.metrics-example.io", device=f"192.0.2.{10 + d}",
                server="192.0.2.53")
    for i in range(200):         # what it asks upstream is what everybody asked it
        ask(f, rnd(i, 15) + ".com", device="192.0.2.53", rcode="NXDOMAIN")
    assert analyze(f, Context()) == []


def test_a_mail_server_that_meets_some_odd_names_is_no_malware():
    f = Fold()
    for i in range(600):
        ask(f, f"customer-shop{i}.com", rcode="NXDOMAIN" if i % 20 == 0 else "NOERROR")
    for i in range(16):                                    # about 2 % of real names look machine-made
        ask(f, rnd(i, 14) + ".com", rcode="NXDOMAIN" if i < 5 else "NOERROR")
    assert analyze(f, Context()) == []


def test_question_and_answer_lines_count_once_and_dnsmasq_answers_find_their_question():
    f = Fold()
    ask(f, "www.teamviewer.com", n=6)
    ask(f, "www.teamviewer.com", n=6, answer=True)
    ask(f, "www.anydesk.com", n=3)
    f.query(ts=DAY, device=None, name="www.anydesk.com", answer=True, blocked=True)
    found = {x.subject: x for x in analyze(f, Context())}
    assert found["teamviewer.com"].count == 6 and found["anydesk.com"].blocked == 3


def test_catalogue_is_clean():
    assert not set(catalogue.SERVICE_OF) & catalogue.ORDINARY
    for d in [*catalogue.SERVICE_OF, *catalogue.ORDINARY]:
        assert d == d.lower().strip(".")
    assert all(engine.is_public(ip) for ip in catalogue.RESOLVERS)
