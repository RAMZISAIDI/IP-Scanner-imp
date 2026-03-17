"""
scanner.py — اكتشاف تلقائي لأجهزة الشبكة المحلية + طابعات الشبكة
إصدار V12: تحسين SNMP ببورتات مخصصة و OID احتياطية للطابعات المشهورة
"""
import ipaddress
import os
import re
import socket
import subprocess
import threading
import urllib.request
from html import unescape
from typing import Dict, List, Optional, Tuple

try:
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData,
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        get_cmd,
    )
    import asyncio
    SNMP_AVAILABLE = True
except Exception:
    SNMP_AVAILABLE = False
    asyncio = None

# ── خريطة البورتات → (وصف, نوع الجهاز) ──────────────────────────────────────
PORT_MAP: Dict[int, Tuple[str, str]] = {
    21:    ("FTP",              "printer"),
    22:    ("SSH",              "server"),
    23:    ("Telnet",           "network"),
    25:    ("SMTP",             "server"),
    53:    ("DNS",              "server"),
    80:    ("HTTP",             "printer"),
    88:    ("Kerberos",         "server"),
    135:   ("RPC/WMI",          "server"),
    139:   ("NetBIOS",          "printer"),
    161:   ("SNMP",             "printer"),
    389:   ("LDAP",             "server"),
    443:   ("HTTPS",            "printer"),
    445:   ("SMB",              "printer"),
    515:   ("LPD/LPR",          "printer"),
    631:   ("IPP/AirPrint",     "printer"),
    636:   ("LDAPS",            "server"),
    902:   ("VMware ESXi",      "server"),
    9100:  ("RAW/JetDirect",    "printer"),
    1194:  ("VPN Gateway",      "server"),
    1433:  ("SQL Server",       "server"),
    1521:  ("Oracle DB",        "server"),
    1556:  ("NetBackup PBX",    "server"),
    2100:  ("Nutanix CVM",      "server"),
    3306:  ("MySQL",            "server"),
    3389:  ("RDP",              "server"),
    3702:  ("WSD",              "printer"),
    5900:  ("VNC",              "server"),
    5985:  ("WinRM",            "server"),
    7210:  ("BJNP",             "printer"),
    8014:  ("SEP Security",     "server"),
    8080:  ("HTTP-Alt",         "printer"),
    8443:  ("HTTPS-Alt",        "printer"),
    9101:  ("RAW-Alt",          "printer"),
    9220:  ("HP Scan",          "printer"),
    9440:  ("Nutanix Prism",    "server"),
    13782: ("NetBackup BPCD",   "server"),
}

QUICK_PORTS = [22, 80, 443, 3389, 445, 53, 8080, 9440, 1556, 13782, 1433, 1194, 9100, 631, 515]
PRINTER_PORTS = [9100, 9101, 631, 515, 7210, 9220, 443, 8443, 80, 8080, 445, 139, 161, 3702, 21, 23]
PRINTER_PORT_LABELS = {
    9100: "RAW / JetDirect",
    9101: "RAW Alt",
    631: "IPP / AirPrint",
    515: "LPD / LPR",
    7210: "Canon BJNP",
    9220: "HP Scan / Device",
    443: "HTTPS Web",
    8443: "HTTPS Alt",
    80: "HTTP Web",
    8080: "HTTP Alt",
    445: "SMB Printing",
    139: "NetBIOS",
    161: "SNMP",
    3702: "WSD Discovery",
    21: "FTP",
    23: "Telnet",
}
PRINT_PRIORITY = [9100, 9101, 631, 515, 7210, 445]
SNMP_PORTS = [161, 1161, 2161]

# Standard Printer-MIB / Host Resources MIB
SNMP_OIDS = {
    "sysName": "1.3.6.1.2.1.1.5.0",
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "serial": "1.3.6.1.2.1.43.5.1.1.17.1",
    "page_count": "1.3.6.1.2.1.43.10.2.1.4.1.1",
    "printer_status": "1.3.6.1.2.1.25.3.5.1.1.1",
    "black_max": "1.3.6.1.2.1.43.11.1.1.8.1.1",
    "black_level": "1.3.6.1.2.1.43.11.1.1.9.1.1",
    "cyan_max": "1.3.6.1.2.1.43.11.1.1.8.1.2",
    "cyan_level": "1.3.6.1.2.1.43.11.1.1.9.1.2",
    "magenta_max": "1.3.6.1.2.1.43.11.1.1.8.1.3",
    "magenta_level": "1.3.6.1.2.1.43.11.1.1.9.1.3",
    "yellow_max": "1.3.6.1.2.1.43.11.1.1.8.1.4",
    "yellow_level": "1.3.6.1.2.1.43.11.1.1.9.1.4",
}

PRINTER_BRAND_HINTS = {
    "hp": ["hp", "laserjet", "officejet", "pagewide", "designjet"],
    "canon": ["canon", "imagerunner", "imagerunner", "pixma", "bjnp"],
    "brother": ["brother", "mfc-", "dcp-", "hl-"],
    "epson": ["epson", "workforce", "ecotank"],
    "ricoh": ["ricoh", "mp c", "aficio", "im c"],
    "xerox": ["xerox", "workcentre", "versalink", "altalink"],
    "kyocera": ["kyocera", "taskalfa", "ecosys"],
}

BRAND_PORT_HINTS = {
    "hp": [161, 9220, 9100, 443, 80, 631],
    "canon": [161, 7210, 9100, 443, 80, 631],
    "brother": [161, 9100, 443, 80, 631, 515],
    "epson": [161, 9100, 443, 80, 631, 515],
    "ricoh": [161, 9100, 443, 80, 631, 515],
    "xerox": [161, 9100, 443, 80, 631, 515],
    "kyocera": [161, 9100, 443, 80, 631, 515],
}

BRAND_SNMP_OID_FALLBACKS = {
    "hp": {
        "serial": ["1.3.6.1.4.1.11.2.3.9.4.2.1.3.3.0"],
    },
    "canon": {
        "serial": ["1.3.6.1.4.1.1602.1.11.1.3.1.4"],
    },
    "brother": {
        "serial": ["1.3.6.1.4.1.2435.2.3.9.1.1.7.0"],
    },
}


def _detect_printer_brand(*values: Optional[str]) -> Optional[str]:
    hay = " ".join([(v or "") for v in values]).lower()
    for brand, hints in PRINTER_BRAND_HINTS.items():
        if any(h in hay for h in hints):
            return brand
    return None


def _preferred_ports_for_brand(brand: Optional[str], all_open: List[int]) -> List[int]:
    ports = list(dict.fromkeys((BRAND_PORT_HINTS.get(brand) or []) + list(all_open)))
    return [p for p in ports if p in PRINTER_PORTS or p in SNMP_PORTS]


def get_own_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_network_cidr(own_ip: str) -> str:
    parts = own_ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def tcp_probe(ip: str, port: int, timeout: float = 0.5) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()
        return result == 0
    except Exception:
        return False


def ping_probe(ip: str) -> bool:
    try:
        cmd = (["ping", "-n", "1", "-w", "500", ip] if os.name == "nt"
               else ["ping", "-c", "1", "-W", "1", ip])
        return subprocess.run(cmd, capture_output=True, timeout=2).returncode == 0
    except Exception:
        return False


def resolve_name(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except Exception:
        return None


def guess_type(ports: List[int]) -> str:
    s = set(ports)
    if s & set(PRINTER_PORTS):
        return "printer"
    if {161, 23} & s:
        return "network"
    return "server"


def smart_name(ip: str, ports: List[int], hostname: Optional[str]) -> str:
    if hostname:
        return hostname
    s = set(ports)
    last = ip.split(".")[-1]
    if s & set(PRINTER_PORTS):
        return _printer_name(ip, hostname, ports)
    if {9440, 2100} & s:
        return f"Nutanix-Node-{last}"
    if {1556, 13782} & s:
        return f"NetBackup-{last}"
    if {88, 389, 445} & s:
        return f"DomainCtrl-{last}"
    if 1433 in s:
        return f"SQLServer-{last}"
    if 1194 in s:
        return f"VPNGateway-{last}"
    if 8014 in s:
        return f"SEPManager-{last}"
    if 3389 in s:
        return f"WinServer-{last}"
    if 161 in s:
        return f"Switch-{last}"
    if 22 in s:
        return f"LinuxHost-{last}"
    if {80, 443} & s:
        return f"WebServer-{last}"
    return f"Host-{last}"


def _fetch_http_title(ip: str, use_https: bool = False, timeout: float = 1.0) -> Optional[str]:
    scheme = "https" if use_https else "http"
    try:
        req = urllib.request.Request(f"{scheme}://{ip}", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(4096).decode("utf-8", errors="ignore")
        match = re.search(r"<title>(.*?)</title>", raw, re.I | re.S)
        if not match:
            return None
        title = unescape(match.group(1)).strip()
        title = re.sub(r"\s+", " ", title)
        return title[:80] if title else None
    except Exception:
        return None


def _guess_printer_model(ip: str, hostname: Optional[str], ports: List[int]) -> Optional[str]:
    text = hostname or ""
    if not text:
        if 80 in ports:
            text = _fetch_http_title(ip, use_https=False) or ""
        elif 443 in ports or 8443 in ports:
            text = _fetch_http_title(ip, use_https=True) or ""
    if not text:
        return None

    patterns = [
        r"(HP\s+[A-Za-z0-9\- ]{3,40})",
        r"(LaserJet\s+[A-Za-z0-9\- ]{2,40})",
        r"(OfficeJet\s+[A-Za-z0-9\- ]{2,40})",
        r"(Canon\s+[A-Za-z0-9\- ]{2,40})",
        r"(iR[- ]?ADV\s*[A-Za-z0-9\- ]{2,40})",
        r"(imageRUNNER\s+[A-Za-z0-9\- ]{2,40})",
        r"(Ricoh\s+[A-Za-z0-9\- ]{2,40})",
        r"(Kyocera\s+[A-Za-z0-9\- ]{2,40})",
        r"(TASKalfa\s*[A-Za-z0-9\- ]{2,40})",
        r"(Xerox\s+[A-Za-z0-9\- ]{2,40})",
        r"(Brother\s+[A-Za-z0-9\- ]{2,40})",
        r"(Epson\s+[A-Za-z0-9\- ]{2,40})",
        r"(Lexmark\s+[A-Za-z0-9\- ]{2,40})",
        r"(Sharp\s+[A-Za-z0-9\- ]{2,40})",
        r"(Konica\s+Minolta\s+[A-Za-z0-9\- ]{2,40})",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.I)
        if m:
            return re.sub(r"\s+", " ", m.group(1)).strip()
    if any(v in text.lower() for v in ["printer", "laserjet", "officejet", "ricoh", "kyocera", "xerox", "canon", "epson", "brother"]):
        return text[:60]
    return None


def scan_single(ip: str, timeout: float = 0.5) -> Optional[Dict]:
    alive = False
    for p in QUICK_PORTS:
        if tcp_probe(ip, p, 0.3):
            alive = True
            break
    if not alive:
        alive = ping_probe(ip)
    if not alive:
        return None

    open_ports: List[int] = []
    lock = threading.Lock()

    def chk(p: int):
        if tcp_probe(ip, p, timeout):
            with lock:
                open_ports.append(p)

    ts = [threading.Thread(target=chk, args=(p,), daemon=True) for p in PORT_MAP]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=timeout + 0.3)

    open_ports.sort()
    hostname = resolve_name(ip)
    return {
        "ip": ip,
        "name": smart_name(ip, open_ports, hostname),
        "hostname": hostname,
        "ports": open_ports,
        "type": guess_type(open_ports),
    }


def scan_network(cidr: str, own_ip: str,
                 max_threads: int = 100, timeout: float = 0.5,
                 on_progress=None, on_found=None) -> List[Dict]:
    net = ipaddress.ip_network(cidr, strict=False)
    ips = [str(h) for h in net.hosts() if str(h) != own_ip]
    total = len(ips)
    results: List[Dict] = []
    checked = [0]
    lock = threading.Lock()
    sem = threading.Semaphore(max_threads)

    def worker(ip: str):
        with sem:
            r = scan_single(ip, timeout)
            with lock:
                checked[0] += 1
                if r:
                    results.append(r)
                    if on_found:
                        on_found(r)
                if on_progress:
                    on_progress(checked[0], total)

    threads = [threading.Thread(target=worker, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def _default_group(title: str, icon: str) -> Dict:
    return {"title": title, "icon": icon, "checks": []}


def _add_check(group: Dict, seen: set, check: Dict):
    if check.get("type") == "tcp":
        key = (group["title"], "tcp", check.get("host"), int(check.get("port", 0)), check.get("name"))
    elif check.get("type") == "http":
        key = (group["title"], "http", check.get("url"), check.get("name"))
    else:
        key = (group["title"], "ping", check.get("host"), check.get("name"))
    if key not in seen:
        group["checks"].append(check)
        seen.add(key)


def _service_groups() -> Dict[str, Dict]:
    return {
        "printers": _default_group("Printers & MFP", "🖨️"),
        "network": _default_group("Network Infrastructure", "🌐"),
        "nutanix": _default_group("Nutanix HCI Nodes", "🖥️"),
        "netbackup": _default_group("NetBackup 5250", "💾"),
        "ad": _default_group("Active Directory", "🔐"),
        "servers": _default_group("Servers & Services", "⚙️"),
        "other": _default_group("Auto Discovered Hosts", "📡"),
        "cloud": _default_group("Cloud & External", "🌍"),
    }


def build_targets(results: List[Dict], own_ip: str,
                  old_cfg: Optional[Dict] = None) -> Dict:
    auth = (old_cfg or {}).get("auth", {"enabled": True, "username": "admin", "password": "Sonatrach@2024"})
    refresh = (old_cfg or {}).get("refresh_seconds", 30)

    groups = _service_groups()
    seen = set()

    for old_group in (old_cfg or {}).get("groups", []):
        title = old_group.get("title", "")
        normalized = title.lower()
        if "printer" in normalized:
            target = groups["printers"]
        elif "network" in normalized:
            target = groups["network"]
        elif "nutanix" in normalized:
            target = groups["nutanix"]
        elif "netbackup" in normalized:
            target = groups["netbackup"]
        elif "active directory" in normalized or "identity" in normalized:
            target = groups["ad"]
        elif "server" in normalized or "application" in normalized:
            target = groups["servers"]
        elif "cloud" in normalized or "external" in normalized:
            target = groups["cloud"]
        else:
            target = groups["other"]
        for check in old_group.get("checks", []):
            _add_check(target, seen, check)

    for h in results:
        ip = h["ip"]
        name = h["name"]
        ports = set(h.get("ports", []))
        host_type = h.get("type", "server")

        if host_type == "printer":
            grp = groups["printers"]
            _add_check(grp, seen, {"type": "ping", "name": name, "host": ip})
            for p in PRINT_PRIORITY:
                if p in ports:
                    _add_check(grp, seen, {"type": "tcp", "name": f"{name} — {PRINTER_PORT_LABELS.get(p, str(p))} ({p})", "host": ip, "port": p})
            for p in [80, 443, 8443, 8080]:
                if p in ports:
                    scheme = "https" if p in {443, 8443} else "http"
                    _add_check(grp, seen, {"type": "http", "name": f"{name} — Web Console", "url": f"{scheme}://{ip}"})
            continue

        if host_type == "network":
            grp = groups["network"]
            _add_check(grp, seen, {"type": "ping", "name": name, "host": ip})
            for p in sorted(ports):
                if p in PORT_MAP:
                    lbl, _ = PORT_MAP[p]
                    _add_check(grp, seen, {"type": "tcp", "name": f"{name} — {lbl} ({p})", "host": ip, "port": p})
            continue

        if 9440 in ports or 2100 in ports:
            g = groups["nutanix"]
            _add_check(g, seen, {"type": "ping", "name": name, "host": ip})
            if 9440 in ports:
                _add_check(g, seen, {"type": "tcp", "name": f"{name} — Prism Central (9440)", "host": ip, "port": 9440})
            if 2100 in ports:
                _add_check(g, seen, {"type": "tcp", "name": f"{name} — CVM Controller (2100)", "host": ip, "port": 2100})

        if 1556 in ports or 13782 in ports:
            g = groups["netbackup"]
            _add_check(g, seen, {"type": "ping", "name": name, "host": ip})
            if 1556 in ports:
                _add_check(g, seen, {"type": "tcp", "name": f"{name} — PBX Service (1556)", "host": ip, "port": 1556})
            if 443 in ports:
                _add_check(g, seen, {"type": "tcp", "name": f"{name} — NetBackup Web (443)", "host": ip, "port": 443})
            if 13782 in ports:
                _add_check(g, seen, {"type": "tcp", "name": f"{name} — BPCD Agent (13782)", "host": ip, "port": 13782})

        ad_ports = {53, 88, 389, 445, 636}
        if ports & ad_ports:
            g = groups["ad"]
            _add_check(g, seen, {"type": "ping", "name": name, "host": ip})
            mapping = {389: "LDAP (389)", 636: "LDAPS (636)", 88: "Kerberos (88)", 53: "DNS (53)", 445: "SMB (445)"}
            for p, label in mapping.items():
                if p in ports:
                    _add_check(g, seen, {"type": "tcp", "name": f"{name} — {label}", "host": ip, "port": p})

        g = groups["servers"]
        if 25 in ports:
            _add_check(g, seen, {"type": "tcp", "name": f"{name} — Exchange SMTP (25)", "host": ip, "port": 25})
        if 1194 in ports:
            _add_check(g, seen, {"type": "tcp", "name": f"{name} — VPN Gateway (1194)", "host": ip, "port": 1194})
        if 1433 in ports:
            _add_check(g, seen, {"type": "tcp", "name": f"{name} — SQL Server (1433)", "host": ip, "port": 1433})
        if 443 in ports and not ({9440, 1556, 13782} & ports):
            _add_check(g, seen, {"type": "tcp", "name": f"{name} — Exchange OWA (443)", "host": ip, "port": 443})
        if 8014 in ports:
            _add_check(g, seen, {"type": "tcp", "name": f"{name} — SEP Security (8014)", "host": ip, "port": 8014})
        if 80 in ports or 443 in ports:
            scheme = "https" if 443 in ports else "http"
            _add_check(g, seen, {"type": "http", "name": f"{name} — Intranet Portal", "url": f"{scheme}://{ip}"})

        matched = any([
            9440 in ports or 2100 in ports,
            1556 in ports or 13782 in ports,
            bool(ports & ad_ports),
            bool(ports & {25, 80, 443, 1194, 1433, 8014}),
        ])
        if not matched:
            _add_check(groups["other"], seen, {"type": "ping", "name": name, "host": ip})
            for p in sorted(ports):
                if p in PORT_MAP:
                    lbl, _ = PORT_MAP[p]
                    _add_check(groups["other"], seen, {"type": "tcp", "name": f"{name} — {lbl} ({p})", "host": ip, "port": p})

    _add_check(groups["cloud"], seen, {"type": "ping", "name": "Google DNS", "host": "8.8.8.8"})
    _add_check(groups["cloud"], seen, {"type": "ping", "name": "Cloudflare DNS", "host": "1.1.1.1"})
    _add_check(groups["cloud"], seen, {"type": "http", "name": "Azure Portal", "url": "https://portal.azure.com"})
    _add_check(groups["cloud"], seen, {"type": "http", "name": "Microsoft 365", "url": "https://portal.office.com"})

    ordered = [groups[k] for k in ["printers", "network", "nutanix", "netbackup", "ad", "servers", "other", "cloud"] if groups[k]["checks"]]
    return {
        "refresh_seconds": refresh,
        "_auto_scanned": __import__('time').strftime("%Y-%m-%d %H:%M:%S"),
        "_own_ip": own_ip,
        "_devices_found": len(results),
        "auth": auth,
        "groups": ordered,
    }


# ── الطابعات ────────────────────────────────────────────────────────────────
def _printer_name(ip: str, hostname: Optional[str], ports: List[int]) -> str:
    if hostname:
        return hostname
    model = _guess_printer_model(ip, hostname, ports)
    if model:
        return model
    last = ip.split(".")[-1]
    if 9100 in ports:
        return f"Printer-RAW-{last}"
    if 631 in ports:
        return f"Printer-IPP-{last}"
    if 515 in ports:
        return f"Printer-LPD-{last}"
    return f"Printer-{last}"


def _suggest_print_port(open_ports: List[int]) -> Optional[int]:
    for p in PRINT_PRIORITY:
        if p in open_ports:
            return p
    return open_ports[0] if open_ports else None


def _percent(level: Optional[int], maximum: Optional[int]) -> Optional[int]:
    try:
        level = int(level)
        maximum = int(maximum)
        if maximum <= 0:
            return None
        if level < 0:
            return None
        return max(0, min(100, round(level * 100 / maximum)))
    except Exception:
        return None


async def _snmp_get_async(ip: str, community: str, oid: str, timeout: float = 1.0, port: int = 161):
    iterator = await get_cmd(
        SnmpEngine(),
        CommunityData(community, mpModel=1),
        await UdpTransportTarget.create((ip, int(port)), timeout=timeout, retries=0),
        ContextData(),
        ObjectType(ObjectIdentity(oid)),
    )
    error_indication, error_status, error_index, var_binds = iterator
    if error_indication or error_status:
        return None
    for _, val in var_binds:
        try:
            return val.prettyPrint()
        except Exception:
            return str(val)
    return None


def snmp_get(ip: str, community: str, oid: str, timeout: float = 1.0, port: int = 161):
    if not SNMP_AVAILABLE:
        return None
    try:
        return asyncio.run(_snmp_get_async(ip, community, oid, timeout=timeout, port=port))
    except Exception:
        return None


DEFAULT_SNMP_COMMUNITIES = ["public", "private", "Public", "admin"]


def _snmp_community_candidates(community: Optional[str] = None, communities: Optional[List[str]] = None) -> List[str]:
    raw = []
    if communities:
        raw.extend(communities)
    if community:
        raw.append(community)
    raw.extend(DEFAULT_SNMP_COMMUNITIES)
    seen = set()
    result = []
    for item in raw:
        value = str(item or "").strip()
        if not value:
            continue
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(value)
    return result or list(DEFAULT_SNMP_COMMUNITIES)


def _snmp_try_ports(ip: str, community: str, oid: str, timeout: float = 1.0, ports: Optional[List[int]] = None):
    for port in (ports or SNMP_PORTS):
        value = snmp_get(ip, community, oid, timeout=timeout, port=port)
        if value not in (None, ""):
            return value, port
    return None, None


def _snmp_try_ports_and_communities(ip: str, oid: str, timeout: float = 1.0, ports: Optional[List[int]] = None, communities: Optional[List[str]] = None):
    tried = []
    for community in _snmp_community_candidates(communities=communities):
        for port in (ports or SNMP_PORTS):
            tried.append({"community": community, "port": int(port)})
            value = snmp_get(ip, community, oid, timeout=timeout, port=port)
            if value not in (None, ""):
                return value, port, community, tried
    return None, None, None, tried


def fetch_snmp_printer_info(ip: str, community: str = "public", timeout: float = 1.0, brand_hint: Optional[str] = None, communities: Optional[List[str]] = None) -> Dict:
    community_candidates = _snmp_community_candidates(community=community, communities=communities)
    info = {
        "enabled": SNMP_AVAILABLE,
        "community": community,
        "community_used": None,
        "communities_tried": community_candidates,
        "reachable": False,
        "sys_name": None,
        "sys_descr": None,
        "serial": None,
        "page_count": None,
        "printer_status": None,
        "consumables": {},
        "brand": brand_hint,
        "snmp_port": None,
        "snmp_ports_tried": list(SNMP_PORTS),
        "snmp_attempts": [],
    }
    if not SNMP_AVAILABLE:
        return info

    sys_name, port, matched_community, attempts = _snmp_try_ports_and_communities(ip, SNMP_OIDS["sysName"], timeout=timeout, ports=SNMP_PORTS, communities=community_candidates)
    info["snmp_attempts"] = attempts
    if port is None:
        sys_descr, port, matched_community, attempts = _snmp_try_ports_and_communities(ip, SNMP_OIDS["sysDescr"], timeout=timeout, ports=SNMP_PORTS, communities=community_candidates)
        info["snmp_attempts"] = attempts
        if port is None:
            return info
        info["sys_descr"] = sys_descr
    else:
        info["sys_name"] = sys_name

    info["reachable"] = True
    info["snmp_port"] = port
    info["community_used"] = matched_community or community_candidates[0]
    info["community"] = info["community_used"]
    brand = _detect_printer_brand(info.get("sys_name"), info.get("sys_descr"), brand_hint) or brand_hint
    info["brand"] = brand

    # read remaining standard OIDs on the working SNMP port
    for key, oid in SNMP_OIDS.items():
        if key == "sysName" and info.get("sys_name"):
            continue
        if key == "sysDescr" and info.get("sys_descr"):
            continue
        value = snmp_get(ip, info["community"], oid, timeout=timeout, port=port)
        if value in (None, ""):
            continue
        info[key] = value

    # vendor-specific fallbacks for famous brands
    brand = _detect_printer_brand(info.get("sys_name"), info.get("sys_descr"), brand_hint) or brand
    info["brand"] = brand
    for field, fallback_oids in (BRAND_SNMP_OID_FALLBACKS.get(brand) or {}).items():
        if info.get(field):
            continue
        for oid in fallback_oids:
            value = snmp_get(ip, info["community"], oid, timeout=timeout, port=port)
            if value not in (None, ""):
                info[field] = value
                break

    if not info.get("serial"):
        descr = info.get("sys_descr") or ""
        m = re.search(r"serial\s*[:#-]?\s*([A-Za-z0-9\-_/]+)", descr, re.I)
        if m:
            info["serial"] = m.group(1)

    consumables = {}
    for color in ["black", "cyan", "magenta", "yellow"]:
        pct = _percent(info.get(f"{color}_level"), info.get(f"{color}_max"))
        if pct is not None:
            consumables[color] = pct
    info["consumables"] = consumables
    return info


def _printer_web_console(ip: str, all_open: List[int]) -> Optional[str]:
    if 443 in all_open:
        return f"https://{ip}"
    if 8443 in all_open:
        return f"https://{ip}:8443"
    if 80 in all_open:
        return f"http://{ip}"
    if 8080 in all_open:
        return f"http://{ip}:8080"
    return None


def _normalize_printer_payload(ip: str, port: int, hostname: Optional[str], all_open: List[int], snmp: Dict) -> Dict:
    sys_name = (snmp.get("sys_name") or "").strip() if snmp else ""
    sys_descr = (snmp.get("sys_descr") or "").strip() if snmp else ""
    serial = (snmp.get("serial") or "").strip() if snmp else ""
    brand = _detect_printer_brand(sys_name, sys_descr, hostname)
    model = _guess_printer_model(ip, hostname, _preferred_ports_for_brand(brand, all_open))
    if not model and sys_descr:
        model = _guess_printer_model(ip, sys_descr, all_open) or sys_descr[:80]
    name = sys_name or _printer_name(ip, hostname, all_open or [port])
    suggested = _suggest_print_port(all_open)
    return {
        "ip": ip,
        "port": int(port),
        "hostname": hostname,
        "name": name,
        "model": model,
        "serial": serial or None,
        "sys_descr": sys_descr or None,
        "status": "ONLINE",
        "protocol": PRINTER_PORT_LABELS.get(port, "CUSTOM"),
        "open_ports": all_open,
        "ports": all_open,
        "open_port_labels": [{"port": p, "label": PRINTER_PORT_LABELS.get(p, str(p))} for p in all_open],
        "suggested_port": suggested,
        "suggested_label": PRINTER_PORT_LABELS.get(suggested, "-") if suggested else None,
        "web": _printer_web_console(ip, _preferred_ports_for_brand(brand, all_open)),
        "brand": brand or snmp.get("brand"),
        "page_count": snmp.get("page_count"),
        "printer_status": snmp.get("printer_status"),
        "snmp_port": snmp.get("snmp_port"),
        "snmp": snmp,
        "consumables": snmp.get("consumables") or {},
    }


def probe_printer_target(ip: str, port: int, timeout: float = 1.5, community: str = "public") -> Dict:
    all_open = [p for p in PRINTER_PORTS if tcp_probe(ip, p, min(timeout, 1.1))]
    online = tcp_probe(ip, port, timeout)
    hostname = resolve_name(ip)
    snmp = fetch_snmp_printer_info(ip, community=community, timeout=min(timeout, 1.0), brand_hint=_detect_printer_brand(hostname))
    payload = _normalize_printer_payload(ip, port, hostname, all_open, snmp)
    payload["status"] = "ONLINE" if online else "OFFLINE"
    if not payload["model"]:
        payload["model"] = _guess_printer_model(ip, hostname, all_open)
    if not payload["consumables"]:
        payload["consumables"] = {"note": "SNMP غير متاح أو community غير صحيحة"}
    return payload


def scan_network_for_printers(cidr: str, max_threads: int = 120, timeout: float = 0.45, community: str = "public") -> List[Dict]:
    net = ipaddress.ip_network(cidr, strict=False)
    ips = [str(h) for h in net.hosts()]
    printers: List[Dict] = []
    lock = threading.Lock()
    sem = threading.Semaphore(max_threads)

    def worker(ip: str):
        with sem:
            open_ports = [p for p in PRINTER_PORTS if tcp_probe(ip, p, timeout)]
            if not open_ports:
                return
            hostname = resolve_name(ip)
            snmp = fetch_snmp_printer_info(ip, community=community, timeout=min(timeout, 0.8), brand_hint=_detect_printer_brand(hostname))
            item = _normalize_printer_payload(ip, _suggest_print_port(open_ports) or open_ports[0], hostname, open_ports, snmp)
            item.update({
                "ports": open_ports,
                "protocols": [PRINTER_PORT_LABELS.get(p, str(p)) for p in open_ports],
                "web": item.get("web") or _printer_web_console(ip, open_ports),
                "type": "printer",
            })
            with lock:
                printers.append(item)

    threads = [threading.Thread(target=worker, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    printers.sort(key=lambda x: tuple(int(p) for p in x["ip"].split(".")))
    return printers
