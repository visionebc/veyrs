"""IP blocking: see, block and unblock addresses and sites on FortiGate, OPNsense and Cloudflare,
and the WAF rules of a Cloudflare zone.

A person decides every block; nothing here needs Sentinel, the event platform
or an AI provider. A block or an unblock writes the database only. The
``ip_blocking.apply`` job (once a minute), or "Update" in the console, carries it
out and reads the device back before it calls a block applied. A WAF rule has no copy
in the database: the API writes it at Cloudflare and reads it back.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="ip_blocking",
    name="IP blocking",
    domain="Network Security",
    description=("Block and unblock addresses and sites by hand on FortiGate, OPNsense and Cloudflare, as the "
                 "source or as the destination of the traffic, until a date or with no end. It has its own role "
                 "and needs neither Sentinel nor AI."),
    default_enabled=False,
    routers=("veyrs.features.ip_blocking.api:router",),
    models=("veyrs.features.ip_blocking.models",),
    jobs=(
        JobSpec("ip_blocking.apply", "veyrs.features.ip_blocking.service:run_all", 60,
                "Apply, re-check and lift what is blocked on each firewall and Cloudflare zone, "
                "and read what a FortiGate quarantines."),
    ),
    console=("ip_blocking.js", "ip_blocking.css"),
    resource_note=("No device is contacted. Blocks in a Cloudflare zone and in the quarantine of a FortiGate still end at "
                   "their expiry, if they have one; the others stay until the module is on again: unblock them first."),
)
