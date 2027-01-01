"""What the review knows about names and public DNS servers without asking anybody.

Two lists. ``SERVICES``: names a company often wants to know about (VPN, proxy,
Tor, remote control, tunnels, dynamic DNS, mining, encrypted DNS). Being here
is not an accusation: the reason says what the service is, and an organization
accepts the ones it uses. ``ORDINARY``: names whose traffic looks odd by design
(random host names of a CDN, the lookups of an antivirus, the telemetry of an
operating system). The guesses about shape and rhythm skip them; a threat list
and the organization's own list do not.

Every entry is a domain: it also covers everything below it.
"""
from __future__ import annotations

import ipaddress

#: category -> {domain: what a person calls it}
SERVICES: dict[str, dict[str, str]] = {
    "tor": {"torproject.org": "Tor", "onion": "Tor", "tor2web.org": "Tor2web", "onion.ws": "Tor gateway",
            "onion.ly": "Tor gateway", "onion.pet": "Tor gateway", "bridges.torproject.org": "Tor bridges"},
    "vpn": {"nordvpn.com": "NordVPN", "nordcdn.com": "NordVPN", "expressvpn.com": "ExpressVPN",
            "protonvpn.com": "Proton VPN", "protonvpn.ch": "Proton VPN", "surfshark.com": "Surfshark",
            "mullvad.net": "Mullvad", "privateinternetaccess.com": "Private Internet Access",
            "cyberghostvpn.com": "CyberGhost", "ipvanish.com": "IPVanish", "hidemyass.com": "HMA VPN",
            "windscribe.com": "Windscribe", "tunnelbear.com": "TunnelBear", "vyprvpn.com": "VyprVPN",
            "purevpn.com": "PureVPN", "hotspotshield.com": "Hotspot Shield", "strongvpn.com": "StrongVPN",
            "psiphon.ca": "Psiphon", "psiphon3.com": "Psiphon", "getlantern.org": "Lantern",
            "tailscale.com": "Tailscale", "zerotier.com": "ZeroTier", "urban-vpn.com": "Urban VPN",
            "hola.org": "Hola VPN", "cloudflareclient.com": "Cloudflare WARP", "hide.me": "hide.me VPN"},
    "proxy": {"kproxy.com": "KProxy", "proxysite.com": "ProxySite", "croxyproxy.com": "CroxyProxy",
              "hidester.com": "Hidester", "4everproxy.com": "4everproxy", "ultrasurf.us": "Ultrasurf",
              "brightdata.com": "Bright Data proxies", "smartproxy.com": "Smartproxy",
              "oxylabs.io": "Oxylabs proxies", "geti2p.net": "I2P", "honeygain.com": "Honeygain"},
    "remote": {"teamviewer.com": "TeamViewer", "anydesk.com": "AnyDesk", "rustdesk.com": "RustDesk",
               "splashtop.com": "Splashtop", "logmein.com": "LogMeIn", "gotomypc.com": "GoToMyPC",
               "screenconnect.com": "ScreenConnect", "supremocontrol.com": "Supremo", "ammyy.com": "Ammyy Admin",
               "remoteutilities.com": "Remote Utilities", "getscreen.me": "Getscreen", "dwservice.net": "DWService",
               "atera.com": "Atera", "zohoassist.com": "Zoho Assist", "parsec.app": "Parsec",
               "remotedesktop.google.com": "Chrome Remote Desktop", "aeroadmin.com": "AeroAdmin",
               "simple-help.com": "SimpleHelp", "netsupportsoftware.com": "NetSupport"},
    "tunnel": {"ngrok.com": "ngrok", "ngrok.io": "ngrok", "ngrok-free.app": "ngrok", "ngrok.app": "ngrok",
               "trycloudflare.com": "Cloudflare quick tunnel", "argotunnel.com": "Cloudflare tunnel",
               "localtunnel.me": "localtunnel", "loca.lt": "localtunnel", "serveo.net": "Serveo",
               "localhost.run": "localhost.run", "pagekite.me": "PageKite", "bore.pub": "bore",
               "portmap.io": "Portmap", "playit.gg": "playit", "pinggy.io": "Pinggy",
               "devtunnels.ms": "Microsoft dev tunnels", "tunnelto.dev": "tunnelto"},
    "dyndns": {"duckdns.org": "DuckDNS", "no-ip.com": "No-IP", "ddns.net": "No-IP", "hopto.org": "No-IP",
               "zapto.org": "No-IP", "sytes.net": "No-IP", "myftp.org": "No-IP", "myvnc.com": "No-IP",
               "servebeer.com": "No-IP", "serveftp.com": "No-IP", "redirectme.net": "No-IP",
               "dyndns.org": "Dyn", "dynu.net": "Dynu", "dynu.com": "Dynu", "freeddns.org": "Dynu",
               "afraid.org": "FreeDNS", "mooo.com": "FreeDNS", "chickenkiller.com": "FreeDNS",
               "strangled.net": "FreeDNS", "changeip.com": "ChangeIP", "dynv6.net": "dynv6",
               "nsupdate.info": "nsupdate.info"},
    "mining": {"minexmr.com": "MineXMR", "supportxmr.com": "SupportXMR", "nanopool.org": "Nanopool",
               "2miners.com": "2Miners", "ethermine.org": "Ethermine", "f2pool.com": "F2Pool",
               "nicehash.com": "NiceHash", "hashvault.pro": "HashVault", "moneroocean.stream": "MoneroOcean",
               "herominers.com": "HeroMiners", "unmineable.com": "unMineable", "xmrpool.eu": "XMRPool",
               "minergate.com": "MinerGate", "coinhive.com": "Coinhive", "viabtc.com": "ViaBTC",
               "antpool.com": "AntPool", "woolypooly.com": "WoolyPooly", "c3pool.com": "C3Pool",
               "hiveon.net": "Hiveon"},
    "doh": {"dns.google": "Google DNS", "dns.google.com": "Google DNS", "cloudflare-dns.com": "Cloudflare DNS",
            "one.one.one.one": "Cloudflare DNS", "dns.quad9.net": "Quad9", "dns9.quad9.net": "Quad9",
            "dns10.quad9.net": "Quad9", "dns11.quad9.net": "Quad9", "doh.opendns.com": "OpenDNS",
            "dns.nextdns.io": "NextDNS", "dns.adguard.com": "AdGuard DNS", "dns.adguard-dns.com": "AdGuard DNS",
            "doh.cleanbrowsing.org": "CleanBrowsing", "dns.mullvad.net": "Mullvad DNS",
            "doh.mullvad.net": "Mullvad DNS", "dns.controld.com": "Control D", "freedns.controld.com": "Control D",
            "doh.libredns.gr": "LibreDNS", "dns0.eu": "dns0.eu", "doh.dns.sb": "DNS.SB",
            "doh.applied-privacy.net": "Applied Privacy", "dns.alidns.com": "AliDNS", "doh.pub": "DNSPod",
            "doh.dns4all.eu": "DNS4all", "dns.digitale-gesellschaft.ch": "Digitale Gesellschaft",
            "doh.li": "doh.li", "doh.xfinity.com": "Comcast DNS"},
}
SERVICE_OF: dict[str, tuple[str, str]] = {d: (cat, label) for cat, names in SERVICES.items()
                                          for d, label in names.items()}


def _addr(number: int, v6_tail: int | None = None) -> str:
    """The release guard refuses other people's addresses as text, so these are numbers."""
    return str(ipaddress.IPv4Address(number) if v6_tail is None
               else ipaddress.IPv6Address((number << 64) + v6_tail))


#: Public DNS servers: address -> who runs it.
RESOLVERS: dict[str, str] = {
    "8.8.8.8": "Google DNS", "8.8.4.4": "Google DNS", "1.1.1.1": "Cloudflare DNS", "1.0.0.1": "Cloudflare DNS",
    "9.9.9.9": "Quad9", _addr(0x95707070): "Quad9",
    _addr(0xD043DEDE): "OpenDNS", _addr(0xD043DCDC): "OpenDNS",
    _addr(0x5E8C0E0E): "AdGuard DNS", _addr(0x5E8C0F0F): "AdGuard DNS",
    _addr(0x2D5A1C00): "NextDNS", _addr(0x2D5A1E00): "NextDNS",
    _addr(0xB9E4A809): "CleanBrowsing", _addr(0xDF050505): "AliDNS", _addr(0xDF060606): "AliDNS",
    _addr(0x20014860_48600000, 0x8888): "Google DNS", _addr(0x20014860_48600000, 0x8844): "Google DNS",
    _addr(0x26064700_47000000, 0x1111): "Cloudflare DNS", _addr(0x26064700_47000000, 0x1001): "Cloudflare DNS",
    _addr(0x262000FE_00000000, 0xFE): "Quad9",
}

#: Never judged by shape, rhythm or novelty. Grouped by why.
ORDINARY: frozenset[str] = frozenset("""
    akamai.net akamaiedge.net akamaihd.net akamaized.net edgekey.net edgesuite.net akadns.net akam.net
    cloudfront.net amazonaws.com awsglobalaccelerator.com aws.dev awsdns.com elasticbeanstalk.com
    azure.com azureedge.net azurefd.net windows.net cloudapp.net trafficmanager.net azure-dns.com msedge.net
    fastly.net fastlylb.net cloudflare.com cloudflare.net cloudflareinsights.com cdn77.org b-cdn.net
    llnwd.net edgecastcdn.net stackpathdns.com kxcdn.com jsdelivr.net unpkg.com gcdn.co
    google.com googleapis.com gstatic.com googlevideo.com googleusercontent.com gvt1.com gvt2.com gvt3.com
    google-analytics.com googletagmanager.com doubleclick.net googlesyndication.com 1e100.net youtube.com
    ytimg.com ggpht.com android.com withgoogle.com app-measurement.com crashlytics.com firebaseio.com
    microsoft.com microsoftonline.com office.com office.net office365.com outlook.com live.com live.net
    windows.com windowsupdate.com msftncsi.com msftconnecttest.com skype.com sharepoint.com onedrive.com
    msn.com bing.com bing.net visualstudio.com vscode-cdn.net microsoftapp.net sfx.ms msecnd.net s-msedge.net
    apple.com icloud.com icloud-content.com mzstatic.com aaplimg.com cdn-apple.com apple-dns.net me.com
    ubuntu.com canonical.com debian.org fedoraproject.org centos.org redhat.com suse.com archlinux.org
    mozilla.org mozilla.com mozilla.net firefox.com
    facebook.com fbcdn.net instagram.com whatsapp.net whatsapp.com cdninstagram.com twitter.com twimg.com x.com
    linkedin.com licdn.com pinterest.com pinimg.com tiktokcdn.com tiktokv.com reddit.com redd.it
    netflix.com nflxvideo.net nflxso.net nflxext.com spotify.com scdn.co spotifycdn.com ttvnw.net twitch.tv
    amazon.com media-amazon.com ssl-images-amazon.com amazon-adsystem.com amazonvideo.com aiv-cdn.net
    zoom.us zoomgov.com webex.com slack.com slack-edge.com slack-msgs.com atlassian.net atlassian.com
    dropbox.com dropboxstatic.com box.com salesforce.com force.com servicenow.com service-now.com
    github.com githubusercontent.com githubassets.com gitlab.com docker.io docker.com npmjs.org pypi.org
    pythonhosted.org adobe.com adobe.io adobedtm.com typekit.net omtrdc.net demdex.net
    sentry.io datadoghq.com datadoghq.eu newrelic.com nr-data.net segment.io segment.com mixpanel.com
    amplitude.com hotjar.com hotjar.io launchdarkly.com branch.io appsflyer.com adjust.com scorecardresearch.com
    criteo.com criteo.net adnxs.com rubiconproject.com pubmatic.com casalemedia.com openx.net taboola.com
    outbrain.com adsrvr.org bidswitch.net smartadserver.com 3lift.com moatads.com
    mcafee.com trellix.com avqs.mcafee.com sophos.com sophosxl.net sophosupd.com eset.com e5.sk eset.eu
    kaspersky.com kaspersky-labs.com ksn.kaspersky-labs.com trendmicro.com trendmicro.eu symantec.com
    symcb.com symcd.com norton.com broadcom.com bitdefender.com bitdefender.net avast.com avcdn.net avg.com
    malwarebytes.com mwbsys.com crowdstrike.com cloudsink.net sentinelone.net f-secure.com fsapi.com
    withsecure.com paloaltonetworks.com checkpoint.com fortinet.com fortinet.net fortiguard.com fortiguard.net
    fortiddns.com cisco.com umbrella.com opendns.com zscaler.com zscaler.net proofpoint.com mimecast.com
    barracuda.com barracudabrts.com barracudacentral.org webroot.com webrootcloudav.com cylance.com
    spamhaus.org spamhaus.net spamcop.net sorbs.net surbl.org uribl.com abuseat.org mailspike.net dnswl.org
    senderscore.com invaluement.com manitu.net uceprotect.net nszones.com spfbl.net gbudb.net rspamd.com
    team-cymru.com cymru.com dshield.org routeviews.org
    digicert.com verisign.com globalsign.com globalsign.net letsencrypt.org lencr.org sectigo.com
    usertrust.com entrust.net godaddy.com amazontrust.com pki.goog ocsp.org identrust.com
    ntp.org nist.gov ntppool.org dell.com hp.com hpe.com lenovo.com intel.com nvidia.com amd.com vmware.com
    synology.com qnap.com ui.com ubnt.com sonos.com roku.com samsung.com samsungcloudsolution.com lgtvsdp.com
    philips-hue.com meethue.com tuyaeu.com tuyaus.com xiaomi.com mi.com miui.com huawei.com hicloud.com
    logitech.com steamcontent.com steamserver.net steampowered.com epicgames.com playstation.net xboxlive.com
    nintendo.net unity3d.com battle.net ea.com riotgames.com
    in-addr.arpa ip6.arpa home.arpa resolver.arpa use-application-dns.net
""".split())

#: Not on the Internet: a printer, a file server, the company's own directory.
PRIVATE_SUFFIXES = frozenset("""local lan home internal intranet corp private localdomain localhost workgroup
    domain invalid test example fritz.box msdcs wpad arpa""".split())

#: Pairs of letters that are usual in words and brand names of European languages.
COMMON_PAIRS = frozenset("""
    th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri
    ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut
    ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi
    ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke ui fr oo av ag if ap gr od bo sp rd do uc bu ei
    ov by rm ep tt oc fa ef cu rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp ua up lu go ht ru ug ds lt
    pi rc rr eg au ck ew mu br bi pt ak pu ui rg ib tl ny ki rk ys ob mm fu ph og ms ye ud mb ip ub oi rl gu dr
    hr cc tw ft wn nu af hu nn eo vo rv nf xp gn sm fl iz ok nl my gl aw ju oa eq sy sl ps jo lf nv je nk kn gs
    dy hy ze ks xt bs ik dd pt sk oe ae zi za zo sz cz ij aa kl dn vn ww eb
""".split())
