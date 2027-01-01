"""Windows Event Log as JSON: Winlogbeat and NXLog ``im_msvistalog``.

Winlogbeat: ``@timestamp``, ``host.name``, ``event.code``, ``winlog.event_id``,
``winlog.channel``, ``winlog.computer_name``, ``winlog.provider_name``,
``winlog.record_id``, ``winlog.event_data.{...}``, ``message`` (nested
objects or flattened dotted keys). NXLog: flat ``EventTime`` (agent-local
``YYYY-MM-DD hh:mm:ss``, read in ctx timezone), ``Hostname``, ``EventID``,
``Channel``, ``SourceName``, ``Message``, ``Severity``, plus the event data
flattened at top level (``TargetUserName``, ``IpAddress`` ...).

Specific mappings (ECS category / type / action / outcome, severity):

=====  ==============  =========  ==========================  =======  ===
id     category        type       action                      outcome  sev
=====  ==============  =========  ==========================  =======  ===
4624   authentication  start      logged-in                   success  10
4625   authentication  start      logon-failed                failure  30
4672   iam             admin      logged-in-special           success  20
4688   process         start      created-process             success  10
4720   iam             creation   added-user-account          success  50
4728   iam             change     added-member-to-group       success  50
7045   configuration   creation   service-installed           success  50
=====  ==============  =========  ==========================  =======  ===

4624/4625: TargetUserName/TargetDomainName -> user.name/domain, LogonType ->
winlog.logon.type, IpAddress/IpPort -> source.ip/port only for a real address
(``-`` and invalid values are skipped), ProcessName -> process.executable +
process.name (basename), WorkstationName -> source.domain; 4625 Status/
SubStatus -> event.reason (a known NTSTATUS text, else the hex code).
4672: SubjectUserName/DomainName, PrivilegeList -> winlog.privileges (list).
4688: NewProcessName -> process.executable/name, CommandLine ->
process.command_line, NewProcessId/ProcessId (``0x1a2b`` hex) ->
process.pid/process.parent.pid, ParentProcessName -> process.parent.name.
4720: TargetUserName -> user.target.name, SubjectUserName -> user.name.
4728: MemberName (the CN of a DN) -> user.target.name (full DN in
user.target.distinguished_name), TargetUserName -> group.name.
7045: ServiceName -> service.name, ImagePath -> file.path, ServiceType ->
service.type, StartType -> service.start_type, AccountName -> service.account.
DNS (an event with QNAME or QueryName): the DNS server's analytic channel (256
QUERY_RECEIVED, 257 RESPONSE_SUCCESS, 258 RESPONSE_FAILURE; the client is Source or
Destination), DNS-Client 3008 and Sysmon 22 (this host asked) -> dns.*.
Any other id: generic mapping with the message; severity from the level word
(Winlogbeat ``log.level`` / NXLog ``Severity``), default 10.

event.code = the id as string, winlog.event_id = int, event.provider =
provider/SourceName. Dataset by channel: Security -> ``windows.security``,
System -> ``windows.system``, others ``windows.<channel sanitized>``
(no channel: security for 46xx/47xx ids, system for 7045, else
``windows.event``). observer Microsoft / Windows. ``_ns`` ``winlog``;
``_original`` = the winlog object (Winlogbeat) or the whole record (NXLog).
"""
from __future__ import annotations

from typing import Any

from .base import (
    ParseContext, ParseError, Record, basename, blank, compact, dataset_name, guarded, json_of,
    put_ip, severity_word, to_int, to_pid, to_port, to_utc, valid_ip,
)
from .dns import _RCODES, rr_type

#: id -> (category, type, action, outcome, severity)
SPECIFIC = {
    4624: ("authentication", "start", "logged-in", "success", 10),
    4625: ("authentication", "start", "logon-failed", "failure", 30),
    4672: ("iam", "admin", "logged-in-special", "success", 20),
    4688: ("process", "start", "created-process", "success", 10),
    4720: ("iam", "creation", "added-user-account", "success", 50),
    4728: ("iam", "change", "added-member-to-group", "success", 50),
    7045: ("configuration", "creation", "service-installed", "success", 50),
}

#: NTSTATUS codes of failed logons (documented by Microsoft for event 4625).
NTSTATUS = {
    "0xc0000064": "user name does not exist",
    "0xc000006a": "wrong password",
    "0xc000006d": "bad user name or password",
    "0xc000006e": "account restriction",
    "0xc000006f": "outside authorized hours",
    "0xc0000070": "unauthorized workstation",
    "0xc0000071": "password expired",
    "0xc0000072": "account disabled",
    "0xc0000133": "clock out of sync",
    "0xc000015b": "logon type not granted",
    "0xc0000193": "account expired",
    "0xc0000224": "password must change",
    "0xc0000234": "account locked out",
    "0xc0000413": "authentication firewall",
}


def _path(rec: dict, dotted: str) -> Any:
    """Nested lookup with a flattened-key fallback (``winlog.event_id``)."""
    if dotted in rec:
        return rec[dotted]
    cur: Any = rec
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _s(v: Any) -> str | None:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v)
    return v.strip() if isinstance(v, str) and not blank(v) else None


def _dn_cn(dn: str) -> str:
    if dn.upper().startswith("CN="):
        out: list[str] = []
        i = 3
        while i < len(dn) and dn[i] != ",":
            if dn[i] == "\\" and i + 1 < len(dn):
                out.append(dn[i + 1])
                i += 2
                continue
            out.append(dn[i])
            i += 1
        return "".join(out) or dn
    return dn


def _dns(out: dict, eid: int, e: Any) -> None:
    out["event.category"], out["network.protocol"] = "network", "dns"
    out["dns.question.name"] = (e("QNAME") or e("QueryName") or "").rstrip(".").lower()
    out["dns.question.type"] = rr_type(e("QTYPE") or e("QueryType"))
    out["event.action"] = "dns-query"
    if e("QNAME"):
        out["dns.type"] = "query" if eid == 256 else "answer"
        if eid in (256, 257, 258):             # 260 and later: this server asking the next one
            put_ip(out, "source.ip", e("Source") if eid == 256 else e("Destination"))
            put_ip(out, "destination.ip", e("InterfaceIP"))
        rcode = to_int(e("RCODE"))
        out["dns.response_code"] = _RCODES.get(rcode, str(rcode)) if rcode is not None and eid != 256 else None
        return
    out["dns.type"] = "answer"
    status = to_int(e("QueryStatus"))
    if status is not None:                     # Windows adds 9000 to the DNS code (9003 = the name does not exist)
        out["dns.response_code"] = _RCODES.get(status - 9000 if status >= 9000 else status, str(status))
    found = [valid_ip(x.strip().removeprefix("::ffff:")) for x in (e("QueryResults") or "").split(";")]
    out["dns.answers"] = [x for x in found if x][:64]
    if e("Image"):
        out["process.executable"], out["process.name"] = e("Image"), basename(e("Image"))
        out["user.name"] = e("User")


@guarded
def parse_windows(record: Record, ctx: ParseContext) -> dict:
    rec = json_of(record)
    winlog = _path(rec, "winlog")
    beat = isinstance(winlog, dict) or "winlog.event_id" in rec
    if beat:
        eid = to_int(_path(rec, "winlog.event_id"))
        if eid is None:
            eid = to_int(_path(rec, "event.code"))
        channel = _s(_path(rec, "winlog.channel"))
        provider = _s(_path(rec, "winlog.provider_name")) or _s(_path(rec, "event.provider"))
        host = _s(_path(rec, "host.name")) or _s(_path(rec, "winlog.computer_name"))
        ed = _path(rec, "winlog.event_data")
        if not isinstance(ed, dict):
            ed = {k[len("winlog.event_data."):]: v for k, v in rec.items()
                  if isinstance(k, str) and k.startswith("winlog.event_data.")}
        ts = to_utc(_path(rec, "@timestamp"), ctx.tzinfo())
        message = _s(rec.get("message"))
        level = _s(_path(rec, "log.level"))
        record_id = _s(_path(rec, "winlog.record_id"))
        original = winlog if isinstance(winlog, dict) else {k: v for k, v in rec.items()
                                                             if str(k).startswith("winlog.")}
    else:
        eid = to_int(rec.get("EventID", rec.get("event_id")))
        channel = _s(rec.get("Channel") or rec.get("channel"))
        provider = _s(rec.get("SourceName") or rec.get("ProviderName"))
        host = _s(rec.get("Hostname") or rec.get("Computer") or rec.get("computer")
                  or rec.get("computer_name"))
        ed = rec.get("EventData") if isinstance(rec.get("EventData"), dict) else rec
        ts = to_utc(rec.get("EventTime") or rec.get("TimeCreated") or rec.get("@timestamp"),
                    ctx.tzinfo())
        message = _s(rec.get("Message") or rec.get("message"))
        level = _s(rec.get("Severity") or rec.get("Level"))
        record_id = _s(rec.get("RecordNumber"))
        original = rec
    if eid is None or not 0 <= eid <= 65535:
        raise ParseError("not a Windows event (no event id)")

    out: dict[str, Any] = {
        "event.kind": "event",
        "event.code": str(eid),
        "winlog.event_id": eid,
        "winlog.channel": channel,
        "winlog.record_id": record_id,
        "event.provider": provider,
        "host.name": host,
        "message": message,
        "observer.vendor": "Microsoft",
        "observer.product": "Windows",
    }
    if ts is not None:
        out["ts"] = ts
    if channel:
        low = channel.lower()
        out["event.dataset"] = ("windows.security" if low == "security" else
                                "windows.system" if low == "system" else
                                dataset_name("windows", channel))
    else:
        out["event.dataset"] = ("windows.system" if eid == 7045 else
                                "windows.security" if 4600 <= eid < 4800 or eid == 1102 else
                                "windows.event")

    def e(key: str) -> str | None:
        return _s(ed.get(key))

    spec = SPECIFIC.get(eid)
    if spec:
        (out["event.category"], out["event.type"], out["event.action"], out["event.outcome"],
         out["event.severity"]) = spec
    else:
        out["event.severity"] = severity_word(level, 10) if level else 10

    if eid in (4624, 4625):
        out["user.name"], out["user.domain"] = e("TargetUserName"), e("TargetDomainName")
        out["winlog.logon.type"] = e("LogonType")
        ip = valid_ip(e("IpAddress"))
        if ip:
            out["source.ip"] = ip
            port = to_port(e("IpPort"))
            out["source.port"] = port if port else None
        out["source.domain"] = e("WorkstationName")
        proc = e("ProcessName")
        if proc:
            out["process.executable"], out["process.name"] = proc, basename(proc)
        out["process.pid"] = to_pid(e("ProcessId"))
        if eid == 4625:
            status, sub = (e("Status") or "").lower(), (e("SubStatus") or "").lower()
            code = sub if sub and sub != "0x0" else status
            if code:
                out["event.reason"] = NTSTATUS.get(code, code)
            out["winlog.status"], out["winlog.sub_status"] = status or None, sub or None
    elif eid == 4672:
        out["user.name"], out["user.domain"] = e("SubjectUserName"), e("SubjectDomainName")
        privs = e("PrivilegeList")
        if privs:
            out["winlog.privileges"] = privs.split()[:64]
    elif eid == 4688:
        exe = e("NewProcessName")
        if exe:
            out["process.executable"], out["process.name"] = exe, basename(exe)
        out["process.command_line"] = e("CommandLine")
        out["process.pid"] = to_pid(e("NewProcessId"))
        out["process.parent.pid"] = to_pid(e("ProcessId"))
        parent = e("ParentProcessName")
        if parent:
            out["process.parent.executable"] = parent
            out["process.parent.name"] = basename(parent)
        out["user.name"], out["user.domain"] = e("SubjectUserName"), e("SubjectDomainName")
    elif eid == 4720:
        out["user.target.name"], out["user.target.domain"] = e("TargetUserName"), e("TargetDomainName")
        out["user.name"], out["user.domain"] = e("SubjectUserName"), e("SubjectDomainName")
    elif eid == 4728:
        member = e("MemberName")
        if member:
            out["user.target.name"] = _dn_cn(member)
            if member != out["user.target.name"]:
                out["user.target.distinguished_name"] = member
        out["user.target.id"] = e("MemberSid")
        out["group.name"], out["group.domain"] = e("TargetUserName"), e("TargetDomainName")
        out["user.name"], out["user.domain"] = e("SubjectUserName"), e("SubjectDomainName")
    elif eid == 7045:
        out["service.name"] = e("ServiceName")
        out["file.path"] = e("ImagePath")
        out["service.type"] = e("ServiceType")
        out["service.start_type"] = e("StartType")
        out["service.account"] = e("AccountName")
    elif e("QNAME") or e("QueryName"):
        _dns(out, eid, e)
    else:
        out["user.name"] = e("TargetUserName") or e("SubjectUserName")
        put_ip(out, "source.ip", e("IpAddress"))
    if not out.get("message") and spec:
        out["message"] = spec[2]
    out = compact(out)
    out["_ns"] = "winlog"
    out["_original"] = original
    return out


parse = parse_windows
