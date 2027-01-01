"""DNS and connections review: names nobody should ask for, and strange addresses.

Reads what the event store already holds (DNS logs of a server, a FortiGate,
Suricata, Zeek or Windows, and the connections and sign-ins of any source) and
says per device what deserves a look and why. ``engine`` judges and knows no
database, ``lists`` keeps the public address lists (country, Tor, VPN,
hosting), ``service`` reads the events, stores the findings and hands them to
risk, alerts, cases and detection rules. No event is copied.

What a person looks up on the Internet is private: the module has permissions
of its own (``dnsreview``), and every look is written to the audit log.

Import-light on purpose (see ``veyrs.modules``).
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="dns_review",
    name="DNS and connections review",
    domain="Security Operations",
    description=("Reviews the DNS logs and the connections per device: dangerous and machine-made names, hidden "
                 "tunnels, DNS that goes around the company, VPN, Tor and remote control, and addresses in "
                 "countries your organization marked. It has permissions of its own, because DNS shows what people do."),
    depends=("events",),
    default_enabled=False,
    routers=("veyrs.features.dns_review.api:router",),
    models=("veyrs.features.dns_review.models",),
    global_tables=frozenset({"ip_lists", "ip_ranges"}),
    jobs=(
        JobSpec("dns_review.review", "veyrs.features.dns_review.jobs:review", 300,
                "Once an hour, or when somebody asks for it, review today's DNS questions and connections; "
                "forget findings older than the events."),
        JobSpec("dns_review.lists", "veyrs.features.dns_review.jobs:lists", 3600,
                "Download the public address lists (country, Tor, VPN, hosting) when they are due."),
    ),
    console=("dns_review.js", "dns_review.css"),
    resource_note=("The hourly review and the download of the address lists stop. Findings, your own list and the "
                   "address lists stay."),
)
