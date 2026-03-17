"""
Sonatrach IT Infrastructure Monitor
Flask Backend + Auto Network Discovery
"""
import base64, csv, io, json, os, socket, subprocess, threading, time, ipaddress
from urllib.parse import urlparse
from flask import Flask, jsonify, render_template, request, Response
from scanner import scan_network_for_printers, probe_printer_target, build_targets, SNMP_AVAILABLE, DEFAULT_SNMP_COMMUNITIES

BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE  = os.path.join(BASE_DIR, "targets.json")
DATA_DIR     = os.path.join(BASE_DIR, "data")
HISTORY_FILE = os.path.join(DATA_DIR, "history.csv")
STATE_FILE   = os.path.join(DATA_DIR, "state.json")
SCAN_FILE    = os.path.join(DATA_DIR, "scan_status.json")
PORT         = 8080
VIRTUAL_PRINTER_IP = "10.255.250.10"
VIRTUAL_PRINTER_NAME = "Virtual HP LaserJet Test"

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))

# ══════════════════════════════════════════════════════
# UTILS
# ══════════════════════════════════════════════════════
def now_str(): return time.strftime("%Y-%m-%d %H:%M:%S")

def ensure_data():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(["time","name","from_state","to_state","target","detail"])

def load_config():
    with open(CONFIG_FILE, encoding="utf-8") as f:
        return json.load(f)

def save_config(cfg):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)

def load_state():
    ensure_data()
    try:
        with open(STATE_FILE, encoding="utf-8") as f: return json.load(f)
    except: return {}

def save_state(s):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=2)

def log_transition(name, target, fr, to, detail):
    ensure_data()
    with open(HISTORY_FILE, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow([now_str(), name, fr, to, target, detail])

def set_scan_status(**kw):
    ensure_data()
    try:
        with open(SCAN_FILE, encoding="utf-8") as f:
            d = json.load(f)
    except:
        d = {}
    d.update(kw)
    with open(SCAN_FILE, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False)

def get_scan_status() -> dict:
    try:
        with open(SCAN_FILE, encoding="utf-8") as f:
            return json.load(f)
    except:
        return {"running": False, "progress": 0, "found": 0, "message": "لم يبدأ فحص بعد"}

# ══════════════════════════════════════════════════════
# NETWORK CHECKS
# ══════════════════════════════════════════════════════
def ping_check(host, timeout_ms=1500):
    try:
        t0 = time.time()
        cmd = (["ping","-n","1","-w",str(timeout_ms),host] if os.name=="nt"
               else ["ping","-c","1","-W",str(max(1,timeout_ms//1000)),host])
        ok = subprocess.run(cmd, capture_output=True, timeout=5).returncode == 0
        return ok, int((time.time()-t0)*1000), "ok" if ok else "timeout"
    except Exception as e: return False, 0, str(e)[:50]

def tcp_check(host, port, timeout=2):
    try:
        t0 = time.time()
        with socket.create_connection((host, port), timeout=timeout):
            return True, int((time.time()-t0)*1000), "open"
    except socket.timeout:           return False, 0, "timeout"
    except ConnectionRefusedError:   return False, 0, "refused"
    except Exception as e:           return False, 0, str(e)[:50]

def http_check(url, timeout=4):
    try:
        p = urlparse(url)
        port = p.port or (443 if p.scheme == "https" else 80)
        ok, ms, d = tcp_check(p.hostname, port, timeout)
        return ok, ms, f"{p.scheme} {d}"
    except Exception as e: return False, 0, str(e)[:50]


def normalize_ip_value(value: str) -> str:
    try:
        return str(ipaddress.ip_address((value or '').strip()))
    except Exception:
        return ''


def upsert_manual_ping_printer(ip: str, name: str, extras: dict | None = None) -> dict:
    cfg = load_config()
    groups = cfg.setdefault('groups', [])
    group = None
    for g in groups:
        title = (g.get('title') or '').lower()
        icon = g.get('icon') or ''
        if 'print' in title or '🖨' in icon:
            group = g
            break
    if group is None:
        group = {'title': 'PRINTERS & MFP', 'icon': '🖨', 'checks': [], 'printers_meta': []}
        groups.append(group)

    meta = group.setdefault('printers_meta', [])
    checks = group.setdefault('checks', [])
    extras = dict(extras or {})
    display_name = (name or '').strip() or extras.get('name') or extras.get('sys_name') or f"Printer {ip.split('.')[-1]}"
    open_ports = sorted({int(x) for x in (extras.get('ports') or extras.get('open_ports') or []) if str(x).isdigit()})
    snmp_port = extras.get('snmp_port')
    has_snmp = bool(extras.get('snmp', {}).get('reachable') or extras.get('snmp_reachable') or snmp_port)
    monitor_mode = 'ping'

    base_meta = {
        'ip': ip,
        'name': display_name,
        'type': 'printer',
        'monitor_mode': monitor_mode,
        'port': int(extras.get('suggested_port') or extras.get('port') or 0),
        'ports': open_ports,
        'web': extras.get('web') or _printer_web_from_ip(ip, open_ports),
        'model': extras.get('model') or '',
        'serial': extras.get('serial') or '',
        'hostname': extras.get('hostname') or '',
        'brand': extras.get('brand') or '',
        'page_count': extras.get('page_count'),
        'printer_status': extras.get('printer_status'),
        'snmp_port': snmp_port,
        'snmp_ports_tried': extras.get('snmp', {}).get('snmp_ports_tried') or extras.get('snmp_ports_tried') or [],
        'snmp_reachable': has_snmp,
        'has_snmp': has_snmp,
        'community': extras.get('community') or 'public',
        'consumables': extras.get('consumables') or extras.get('snmp', {}).get('consumables') or {},
        'sys_descr': extras.get('sys_descr') or extras.get('snmp', {}).get('sys_descr') or '',
        'snmp': extras.get('snmp') or {},
    }

    existing_meta = next((p for p in meta if (p.get('ip') or p.get('host')) == ip), None)
    if existing_meta:
        existing_meta.update(base_meta)
    else:
        meta.append(base_meta)

    replaced = False
    for idx, check in enumerate(list(checks)):
        if (check.get('host') or '') == ip:
            checks[idx] = {'type': 'ping', 'name': display_name, 'host': ip}
            replaced = True
            break
    if not replaced:
        checks.append({'type': 'ping', 'name': display_name, 'host': ip})

    save_config(cfg)
    return {'ip': ip, 'name': display_name}


def virtual_printer_payload(ip: str = VIRTUAL_PRINTER_IP, name: str = VIRTUAL_PRINTER_NAME) -> dict:
    snmp = {
        "enabled": True,
        "community": "public",
        "community_used": "public",
        "communities_tried": ["public", "private", "Public", "admin"],
        "reachable": True,
        "sys_name": name,
        "sys_descr": "HP LaserJet Pro 400 M401dn (Virtual Test Mode)",
        "serial": "VIRTUAL-HP-400-M401DN",
        "page_count": 12345,
        "printer_status": 3,
        "consumables": {"black": 82, "cyan": 64, "magenta": 58, "yellow": 71},
        "brand": "hp",
        "snmp_port": 161,
        "snmp_ports_tried": [161, 1161, 2161],
    }
    return {
        "ip": ip,
        "port": 9100,
        "hostname": "virtual-printer",
        "name": name,
        "model": snmp["sys_descr"],
        "serial": snmp["serial"],
        "sys_descr": snmp["sys_descr"],
        "status": "ONLINE",
        "protocol": "RAW / JetDirect",
        "open_ports": [9100, 80, 161],
        "ports": [9100, 80, 161],
        "open_port_labels": [{"port": 9100, "label": "RAW / JetDirect"}, {"port": 80, "label": "HTTP Web"}, {"port": 161, "label": "SNMP"}],
        "suggested_port": 9100,
        "suggested_label": "RAW / JetDirect",
        "web": f"http://{ip}",
        "brand": "hp",
        "page_count": snmp["page_count"],
        "printer_status": snmp["printer_status"],
        "snmp_port": 161,
        "snmp_ports_tried": [161, 1161, 2161],
        "snmp_reachable": True,
        "has_snmp": True,
        "community": "public",
        "consumables": snmp["consumables"],
        "snmp": snmp,
        "virtual": True,
        "type": "printer",
        "monitor_mode": "ping",
    }


def upsert_virtual_printer() -> dict:
    cfg = load_config()
    groups = cfg.setdefault('groups', [])
    group = None
    for g in groups:
        if 'print' in (g.get('title') or '').lower() or '🖨' in (g.get('icon') or ''):
            group = g
            break
    if group is None:
        group = {'title': 'PRINTERS & MFP', 'icon': '🖨', 'checks': [], 'printers_meta': []}
        groups.append(group)
    meta = group.setdefault('printers_meta', [])
    checks = group.setdefault('checks', [])
    payload = virtual_printer_payload()
    existing_meta = next((p for p in meta if (p.get('ip') or p.get('host')) == VIRTUAL_PRINTER_IP), None)
    if existing_meta:
        existing_meta.update(payload)
    else:
        meta.append(payload)
    replaced = False
    for idx, check in enumerate(list(checks)):
        if (check.get('host') or '') == VIRTUAL_PRINTER_IP:
            checks[idx] = {'type': 'ping', 'name': VIRTUAL_PRINTER_NAME, 'host': VIRTUAL_PRINTER_IP, 'virtual': True}
            replaced = True
            break
    if not replaced:
        checks.append({'type': 'ping', 'name': VIRTUAL_PRINTER_NAME, 'host': VIRTUAL_PRINTER_IP, 'virtual': True})
    save_config(cfg)
    return payload


def delete_virtual_printer() -> None:
    cfg = load_config()
    groups = cfg.setdefault('groups', [])
    for g in groups:
        if 'print' not in (g.get('title') or '').lower() and '🖨' not in (g.get('icon') or ''):
            continue
        g['printers_meta'] = [p for p in (g.get('printers_meta') or []) if (p.get('ip') or p.get('host')) != VIRTUAL_PRINTER_IP]
        g['checks'] = [c for c in (g.get('checks') or []) if (c.get('host') or '') != VIRTUAL_PRINTER_IP]
    save_config(cfg)

# ══════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════
def check_auth(cfg):
    a = cfg.get("auth", {})
    if not a.get("enabled"): return True
    hdr = request.headers.get("Authorization", "")
    if not hdr.startswith("Basic "): return False
    try:
        u, p = base64.b64decode(hdr.split()[1]).decode().split(":", 1)
        return u == a.get("username", "admin") and p == a.get("password", "admin")
    except: return False

def auth_resp():
    return Response("Auth required", 401,
                    {"WWW-Authenticate": 'Basic realm="Sonatrach IT Monitor"'})

def _normalize_json_array(payload):
    if payload in (None, "", "null"):
        return []
    try:
        data = json.loads(payload)
        if isinstance(data, list):
            return data
        return [data]
    except Exception:
        return []


def _guess_ports_from_driver(driver_name: str) -> list:
    text = (driver_name or "").lower()
    ports = []
    if any(k in text for k in ["xerox", "hp", "lexmark", "canon", "ricoh", "kyocera", "brother", "epson"]):
        ports.extend([9100, 631, 515, 80, 443, 161])
    return ports or [9100]


def _printer_web_from_ip(ip: str, ports: list) -> str:
    if 443 in ports: return f"https://{ip}"
    if 80 in ports: return f"http://{ip}"
    if 8443 in ports: return f"https://{ip}:8443"
    if 8080 in ports: return f"http://{ip}:8080"
    return ""


def discover_printers_from_print_server(server: str = "") -> dict:
    if os.name != "nt":
        return {
            "ok": False,
            "message": "استيراد Print Server يعمل فقط عند تشغيل البرنامج على Windows Print Server أو جهاز Windows يملك صلاحية الوصول.",
            "printers": [],
        }

    server = (server or ".").strip() or "."
    ps = [
        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
        (
            "$ErrorActionPreference='Stop';"
            f"$srv='{server}';"
            "$printers = Get-Printer -ComputerName $srv | "
            "Select-Object Name,DriverName,PortName,Shared,Published,Type,ComputerName;"
            "$ports = Get-PrinterPort -ComputerName $srv | "
            "Select-Object Name,PrinterHostAddress,PortNumber;"
            "$out = [pscustomobject]@{printers=$printers; ports=$ports};"
            "$out | ConvertTo-Json -Depth 6 -Compress"
        )
    ]
    proc = subprocess.run(ps, capture_output=True, text=True, timeout=45)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "PowerShell error").strip().splitlines()[-1]
        return {"ok": False, "message": msg, "printers": []}

    try:
        payload = json.loads(proc.stdout)
    except Exception:
        return {"ok": False, "message": "تعذر قراءة نتيجة PowerShell", "printers": []}

    printers = payload.get("printers") or []
    ports = payload.get("ports") or []
    if isinstance(printers, dict): printers = [printers]
    if isinstance(ports, dict): ports = [ports]

    port_map = {}
    for port in ports:
        name = (port.get("Name") or "").strip()
        if not name:
            continue
        port_map[name.lower()] = {
            "ip": (port.get("PrinterHostAddress") or "").strip(),
            "port": int(port.get("PortNumber") or 9100),
        }

    out = []
    for pr in printers:
        pname = (pr.get("Name") or "").strip()
        dname = (pr.get("DriverName") or "").strip()
        port_name = (pr.get("PortName") or "").strip()
        pm = port_map.get(port_name.lower(), {})
        ip = (pm.get("ip") or "").strip()
        if not ip or not any(ch.isdigit() for ch in ip):
            continue
        base_port = int(pm.get("port") or 9100)
        ports_hint = sorted(set([base_port] + _guess_ports_from_driver(dname)))
        out.append({
            "ip": ip,
            "name": pname or ip,
            "model": dname or None,
            "port": base_port,
            "ports": ports_hint,
            "web": _printer_web_from_ip(ip, ports_hint),
            "type": "tcp",
            "source": "print_server",
            "server": server,
            "shared": bool(pr.get("Shared")),
            "published": bool(pr.get("Published")),
            "driver": dname or None,
            "port_name": port_name or None,
        })

    out.sort(key=lambda x: tuple(int(p) if p.isdigit() else 0 for p in x["ip"].split(".")))
    return {"ok": True, "server": server, "count": len(out), "printers": out, "message": f"تم العثور على {len(out)} طابعة من Print Server"}

# ══════════════════════════════════════════════════════
# CHECKS ENGINE
# ══════════════════════════════════════════════════════
def run_one(c):
    t = c.get("type", "").lower()
    name = c.get("name", "?")
    host = c.get("host", "")
    url = c.get("url", "")
    if c.get("virtual") or host == VIRTUAL_PRINTER_IP or VIRTUAL_PRINTER_IP in url:
        tgt = host or url or VIRTUAL_PRINTER_IP
        return {"name": name, "type": t or "ping", "target": tgt, "ok": True, "ms": 1, "detail": "virtual online", "checked_at": now_str()}
    if   t == "ping": ok,ms,d = ping_check(host); tgt = host
    elif t == "tcp":  ok,ms,d = tcp_check(host, int(c.get("port",0))); tgt = f"{host}:{c.get('port','')}"
    elif t == "http": ok,ms,d = http_check(url); tgt = url
    else:             ok,ms,d,tgt = False,0,"unknown type","-"
    return {"name":name,"type":t,"target":tgt,"ok":ok,"ms":ms,"detail":d,"checked_at":now_str()}

def run_all(cfg):
    prev, new_state = load_state(), {}
    groups_out, up, down = [], 0, 0
    for g in cfg.get("groups", []):
        buf, lock = {}, threading.Lock()
        checks = g.get("checks", [])
        def worker(i, c):
            r = run_one(c)
            with lock: buf[i] = r
        threads = [threading.Thread(target=worker, args=(i,c), daemon=True) for i,c in enumerate(checks)]
        for t in threads: t.start()
        for t in threads: t.join(timeout=7)
        results = [buf.get(i, {"name":checks[i].get("name","?"),"type":"?","target":"-",
                                "ok":False,"ms":0,"detail":"timeout","checked_at":now_str()})
                   for i in range(len(checks))]
        g_up = g_dn = 0
        for r in results:
            k = f"{r['type']}|{r['name']}|{r['target']}"
            s = "OK" if r["ok"] else "DOWN"
            new_state[k] = s
            if k in prev and prev[k] != s:
                log_transition(r["name"], r["target"], prev[k], s, r["detail"])
            if r["ok"]: up+=1; g_up+=1
            else:       down+=1; g_dn+=1
        results.sort(key=lambda r: (r["ok"], r["name"]))
        groups_out.append({"title":g.get("title","Group"),"icon":g.get("icon","📡"),
                           "summary":{"up":g_up,"down":g_dn},"results":results})
    save_state(new_state)
    return {"generated_at":now_str(), "refresh_seconds":int(cfg.get("refresh_seconds",30)),
            "summary":{"up":up,"down":down,"total":up+down}, "groups":groups_out}

# ══════════════════════════════════════════════════════
# AUTO DISCOVERY
# ══════════════════════════════════════════════════════
_disc_lock = threading.Lock()

def _run_discovery(cidr: str, own_ip: str):
    """يشتغل في thread منفصل"""
    from scanner import scan_network, build_targets
    try:
        set_scan_status(running=True, progress=0, found=0,
                        message=f"🔍 جاري فحص {cidr} ...",
                        started_at=now_str(), network=cidr)

        found = []
        total_ips = 254  # تقدير

        def on_progress(checked, total):
            nonlocal total_ips
            total_ips = total
            pct = round(checked / max(total, 1) * 100, 1)
            set_scan_status(running=True, progress=pct,
                            checked=checked, total=total, found=len(found),
                            message=f"🔍 فحص ... {checked}/{total}")

        def on_found(h):
            found.append(h)
            set_scan_status(running=True, found=len(found),
                            message=f"✅ اكتُشف: {h['name']} ({h['ip']})")
            print(f"  [scan] ✅  {h['ip']:16s}  {h['name']}  ports={h.get('ports',[])}")

        results = scan_network(cidr, own_ip,
                               max_threads=100, timeout=0.5,
                               on_progress=on_progress, on_found=on_found)

        # احفظ نسخة احتياطية من القديم
        try:
            old_cfg = load_config()
        except:
            old_cfg = None

        new_cfg = build_targets(results, own_ip, old_cfg)
        save_config(new_cfg)

        set_scan_status(running=False, progress=100,
                        found=len(results),
                        message=f"✅ اكتمل — {len(results)} جهاز مكتشف",
                        completed_at=now_str())
        print(f"\n  [scan] ✅ اكتمل — {len(results)} جهاز — تم تحديث targets.json\n")

    except Exception as e:
        set_scan_status(running=False, progress=0,
                        message=f"❌ خطأ: {e}", error=str(e))
        print(f"  [scan] ❌ خطأ: {e}")
    finally:
        _disc_lock.release()

def start_discovery(cidr: str, own_ip: str) -> bool:
    """يبدأ الاكتشاف إذا لم يكن جارياً — يعيد True إذا بدأ"""
    if not _disc_lock.acquire(blocking=False):
        return False
    t = threading.Thread(target=_run_discovery, args=(cidr, own_ip), daemon=True)
    t.start()
    return True

def merge_printers_into_config(printers):
    cfg = load_config()
    fake_results = []
    for p in printers:
        fake_results.append({
            "ip": p.get("ip"),
            "name": p.get("name") or p.get("hostname") or f"Printer-{str(p.get('ip','')).split('.')[-1]}",
            "hostname": p.get("hostname"),
            "ports": p.get("ports", []),
            "type": "printer",
        })
    new_cfg = build_targets(fake_results, _own_ip, cfg)
    save_config(new_cfg)
    return len(fake_results), new_cfg

# ══════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════
@app.route("/")
def index():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    return render_template("index.html")

@app.route("/api/status")
def api_status():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    return jsonify(run_all(cfg))

@app.route("/api/netinfo")
def api_netinfo():
    """إرجاع معلومات الشبكة الحالية (CIDR تلقائياً)"""
    return jsonify({"cidr": _cidr, "own_ip": _own_ip, "port": PORT})

@app.route("/api/history")
def api_history():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    ensure_data()
    rows = []
    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, encoding="utf-8") as f:
            rows = list(csv.DictReader(f))[::-1][:500]
    return jsonify(rows)

# ── Discovery endpoints ────────────────────────────────
@app.route("/api/discover", methods=["POST"])
def api_discover():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data    = request.get_json(silent=True) or {}
    own_ip  = data.get("own_ip")  or _own_ip
    cidr    = data.get("cidr")    or _cidr
    ok = start_discovery(cidr, own_ip)
    if not ok:
        return jsonify({"ok": False, "message": "الفحص جارٍ بالفعل..."})
    return jsonify({"ok": True, "message": f"بدأ فحص {cidr}", "cidr": cidr})

@app.route("/api/discover/status")
def api_discover_status():
    return jsonify(get_scan_status())

@app.route("/api/network/info")
def api_network_info():
    return jsonify({"own_ip": _own_ip, "cidr": _cidr,
                    "hostname": socket.gethostname()})

@app.route("/api/printers/scan", methods=["POST"])
def api_printers_scan():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    cidr = data.get("cidr") or _cidr
    community = (data.get("community") or "public").strip() or "public"
    printers = scan_network_for_printers(cidr, max_threads=120, timeout=0.45, community=community)
    return jsonify({
        "ok": True,
        "cidr": cidr,
        "count": len(printers),
        "printers": printers,
        "community": community,
        "snmp_available": SNMP_AVAILABLE,
        "scanned_at": now_str(),
    })

@app.route("/api/printers/manual-ping", methods=["POST"])
def api_printers_manual_ping():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    ip = normalize_ip_value(data.get("ip") or "")
    name = (data.get("name") or "").strip()
    if not ip:
        return jsonify({"ok": False, "message": "IP غير صالح"}), 400

    ok, ms, detail = ping_check(ip)
    if not ok:
        return jsonify({
            "ok": False,
            "status": "down",
            "ip": ip,
            "name": name or ip,
            "ms": ms,
            "detail": detail,
            "message": f"{ip} لا يرد على Ping"
        }), 200

    community = (data.get("community") or "public").strip() or "public"
    communities = data.get("communities") or DEFAULT_SNMP_COMMUNITIES
    probe = probe_printer_target(ip, port=9100, timeout=2.0, community=community)
    matched_community = (probe.get("snmp") or {}).get("community_used") or community
    probe["community"] = matched_community
    probe["communities_tried"] = (probe.get("snmp") or {}).get("communities_tried") or list(DEFAULT_SNMP_COMMUNITIES)
    saved = upsert_manual_ping_printer(ip, name, extras=probe)
    snmp_ok = bool((probe.get("snmp") or {}).get("reachable") or probe.get("snmp_port"))
    snmp_port = (probe.get("snmp") or {}).get("snmp_port") or probe.get("snmp_port")
    snmp_note = f" + SNMP على البورت {snmp_port}" if snmp_ok and snmp_port else (" + SNMP" if snmp_ok else "")
    if snmp_ok and matched_community:
        snmp_note += f" ({matched_community})"
    return jsonify({
        "ok": True,
        "status": "up",
        **saved,
        "ms": ms,
        "detail": detail,
        "probe": probe,
        "snmp_available": SNMP_AVAILABLE,
        "message": f"تمت إضافة {saved['name']} ومراقبته عبر Ping فقط{snmp_note}"
    })

@app.route("/api/printers/virtual", methods=["POST"])
def api_printers_virtual():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "create").strip().lower()
    if action == "delete":
        delete_virtual_printer()
        return jsonify({"ok": True, "action": "delete", "message": "تم حذف الطابعة الافتراضية"})
    payload = upsert_virtual_printer()
    return jsonify({"ok": True, "action": "create", "printer": payload, "message": "تم إنشاء الطابعة الافتراضية للاختبار"})

@app.route("/api/printers/check", methods=["POST"])
def api_printers_check():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    ip = (data.get("ip") or "").strip()
    port = int(data.get("port") or 9100)
    community = (data.get("community") or "public").strip() or "public"
    if not ip:
        return jsonify({"ok": False, "message": "IP is required"}), 400
    if ip == VIRTUAL_PRINTER_IP:
        result = virtual_printer_payload(ip=ip)
    else:
        result = probe_printer_target(ip, port, timeout=1.5, community=community)
    return jsonify({"ok": True, "snmp_available": SNMP_AVAILABLE, **result})

@app.route("/api/printers/printserver", methods=["POST"])
def api_printers_printserver():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    server = (data.get("server") or ".").strip() or "."
    result = discover_printers_from_print_server(server)
    code = 200 if result.get("ok") else 500
    return jsonify(result), code

@app.route("/api/printers/nmap", methods=["POST"])
def api_printers_nmap():
    """فحص طابعة واحدة أو شبكة كاملة باستخدام nmap"""
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return jsonify({"ok": False, "message": "target (IP or CIDR) is required"}), 400

    import subprocess, shutil, re, time
    if not shutil.which("nmap"):
        return jsonify({"ok": False, "message": "nmap غير مثبت على السيرفر. شغّل: apt install nmap"}), 500

    # منافذ الطابعات الشائعة
    PRINTER_PORTS = "9100,515,631,80,443,161,8080,8443"

    try:
        t0 = time.time()
        cmd = [
            "nmap", "-sS" if os.getuid() == 0 else "-sT",
            "-p", PRINTER_PORTS,
            "--open",           # فقط المنافذ المفتوحة
            "-T4",              # سرعة فحص
            "--host-timeout", "10s",
            "-oX", "-",         # XML output
            target
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        elapsed = round(time.time() - t0, 1)
        xml_out = proc.stdout

        # تحليل XML
        import xml.etree.ElementTree as ET
        printers = []
        try:
            root = ET.fromstring(xml_out)
            for host in root.findall(".//host"):
                status = host.find("status")
                if status is None or status.get("state") != "up":
                    continue

                # IP
                ip = ""
                hostname = ""
                for addr in host.findall("address"):
                    if addr.get("addrtype") == "ipv4":
                        ip = addr.get("addr", "")
                for hn in host.findall(".//hostname"):
                    hostname = hn.get("name", "")

                # منافذ مفتوحة
                open_ports = []
                services = []
                for port in host.findall(".//port"):
                    state = port.find("state")
                    if state is not None and state.get("state") == "open":
                        portid = int(port.get("portid", 0))
                        svc   = port.find("service")
                        sname = svc.get("name", "") if svc is not None else ""
                        sprod = svc.get("product", "") if svc is not None else ""
                        open_ports.append(portid)
                        services.append({"port": portid, "service": sname, "product": sprod})

                if not ip:
                    continue

                # تحديد اسم/نوع الطابعة من المنافذ
                label = "Printer"
                if 9100 in open_ports:   label = "RAW Print (9100)"
                elif 631 in open_ports:  label = "IPP Printer (631)"
                elif 515 in open_ports:  label = "LPD Printer (515)"

                web_url = ""
                if 443 in open_ports:    web_url = f"https://{ip}"
                elif 80 in open_ports:   web_url = f"http://{ip}"
                elif 8443 in open_ports: web_url = f"https://{ip}:8443"
                elif 8080 in open_ports: web_url = f"http://{ip}:8080"

                suggested_port = 9100 if 9100 in open_ports else (631 if 631 in open_ports else (515 if 515 in open_ports else (open_ports[0] if open_ports else 9100)))

                printers.append({
                    "ip":             ip,
                    "hostname":       hostname or ip,
                    "name":           f"Printer — {ip}",
                    "label":          label,
                    "open_ports":     open_ports,
                    "services":       services,
                    "suggested_port": suggested_port,
                    "web":            web_url,
                    "snmp":           161 in open_ports,
                })
        except ET.ParseError:
            pass

        return jsonify({
            "ok":       True,
            "target":   target,
            "found":    len(printers),
            "printers": printers,
            "elapsed":  elapsed,
            "ports_scanned": PRINTER_PORTS,
        })

    except subprocess.TimeoutExpired:
        return jsonify({"ok": False, "message": "انتهت مهلة nmap (120 ثانية)"}), 504
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@app.route("/api/printers/snmp", methods=["POST"])
def api_printer_snmp():
    """جلب معلومات طابعة كاملة عبر SNMP"""
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    ip        = (data.get("ip") or "").strip()
    community = (data.get("community") or "public").strip() or "public"
    port      = int(data.get("port") or 9100)
    if not ip:
        return jsonify({"ok": False, "message": "IP مطلوب"}), 400
    from scanner import fetch_snmp_printer_info, probe_printer_target, SNMP_AVAILABLE
    if not SNMP_AVAILABLE:
        return jsonify({"ok": False, "message": "مكتبة pysnmp غير مثبتة — شغّل: pip install pysnmp"}), 500
    try:
        if ip == VIRTUAL_PRINTER_IP:
            payload = virtual_printer_payload(ip=ip)
            return jsonify({"ok": True, "ip": ip, "community": "public", "snmp": payload["snmp"], "probe": payload, "snmp_available": True})
        communities = data.get("communities") or DEFAULT_SNMP_COMMUNITIES
        info = fetch_snmp_printer_info(ip, community=community, communities=communities, timeout=2.0)
        probe = probe_printer_target(ip, port=port, timeout=2.0, community=community)
        return jsonify({
            "ok":       True,
            "ip":       ip,
            "community":community,
            "snmp":     info,
            "probe":    probe,
            "snmp_available": SNMP_AVAILABLE,
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    printers = data.get("printers") or []
    count, new_cfg = merge_printers_into_config(printers)
    return jsonify({
        "ok": True,
        "saved": count,
        "groups": len(new_cfg.get("groups", [])),
        "message": f"تم حفظ {count} طابعة داخل targets.json"
    })

@app.route("/api/probe", methods=["POST"])
def api_probe():
    """فحص سريع لأي IP"""
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    ip   = (data.get("ip") or "").strip().split(":")[0]
    if not ip:
        return jsonify({"ok": False, "message": "IP مطلوب"}), 400
    from scanner import tcp_probe
    import subprocess, platform
    PORTS = [80, 443, 22, 8080, 8443, 445, 3389, 23, 9100, 515, 631]
    for port in PORTS:
        try:
            if tcp_probe(ip, port, timeout=0.6):
                return jsonify({"ok": True, "ip": ip, "method": "tcp:{}".format(port)})
        except Exception:
            pass
    try:
        flag = "-n" if platform.system().lower() == "windows" else "-c"
        res  = subprocess.run(["ping", flag, "1", "-W", "1", ip],
                              capture_output=True, timeout=3)
        if res.returncode == 0:
            return jsonify({"ok": True, "ip": ip, "method": "icmp"})
    except Exception:
        pass
    return jsonify({"ok": False, "ip": ip, "method": "none"})

@app.route("/api/config")
def api_config_get():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    return jsonify(cfg)

@app.route("/api/config/save", methods=["POST"])
def api_config_save():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    data = request.get_json(silent=True) or {}
    # نحافظ على auth و refresh_seconds من القديم
    data["auth"] = cfg.get("auth", data.get("auth", {}))
    data["refresh_seconds"] = data.get("refresh_seconds", cfg.get("refresh_seconds", 30))
    # تأكد كل check له type صحيح
    for g in data.get("groups", []):
        g["checks"] = [c for c in g.get("checks", []) if c.get("name") or c.get("host") or c.get("url")]
    save_config(data)
    return jsonify({"ok": True, "groups": len(data.get("groups", [])), "message": "تم الحفظ"})


def api_printers_export_csv():
    cfg = load_config()
    if not check_auth(cfg): return auth_resp()
    cidr = request.args.get("cidr") or _cidr
    community = (data.get("community") or "public").strip() or "public"
    printers = scan_network_for_printers(cidr, max_threads=120, timeout=0.45, community=community)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "model", "serial", "ip", "suggested_port", "suggested_label", "all_ports", "hostname", "page_count", "black", "cyan", "magenta", "yellow", "web"])
    for p in printers:
        w.writerow([
            p.get("name"), p.get("model"), p.get("serial"), p.get("ip"), p.get("suggested_port"), p.get("suggested_label"),
            ";".join(str(x) for x in p.get("ports", [])), p.get("hostname"), p.get("page_count"),
            (p.get("consumables") or {}).get("black"), (p.get("consumables") or {}).get("cyan"),
            (p.get("consumables") or {}).get("magenta"), (p.get("consumables") or {}).get("yellow"), p.get("web")
        ])
    filename = f"printers_{cidr.replace('/', '_')}.csv"
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={filename}"})

# ══════════════════════════════════════════════════════
# STARTUP
# ══════════════════════════════════════════════════════
def get_own_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close()
        return ip
    except:
        return "127.0.0.1"

_own_ip = get_own_ip()
parts   = _own_ip.split(".")
_cidr   = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24" if len(parts) == 4 else "192.168.1.0/24"

if __name__ == "__main__":
    ensure_data()

    print("\n" + "═"*56)
    print("  🛢️  Sonatrach IT Infrastructure Monitor")
    print("═"*56)
    print(f"  🌐  IP الجهاز  : {_own_ip}")
    print(f"  📡  الشبكة     : {_cidr}")
    print(f"  🔗  الرابط     : http://{_own_ip}:{PORT}")
    print(f"  🔗  محلي       : http://localhost:{PORT}")
    print(f"  🔑  الدخول     : admin / Sonatrach@2024")
    print("═"*56)

    # هل سبق الفحص؟
    try:
        cfg = load_config()
        scanned = cfg.get("_auto_scanned")
    except:
        scanned = None

    # الاكتشاف التلقائي معطّل — أضف الطابعات يدوياً من لوحة Printer Monitor
    print(f"\n  ✅ جاهز — أضف الطابعات يدوياً من لوحة Printer Monitor")
    print(f"  🔄 للفحص اليدوي: POST http://localhost:{PORT}/api/discover\n")

    app.run(host="0.0.0.0", port=PORT, threaded=True)
