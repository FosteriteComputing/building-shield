#!/usr/bin/env python3
"""
Building Shield - passive monitor for building control networks (BACnet/IP).

It ONLY LISTENS. It never sends packets, never logs in to anything, and never
changes a setting. Run it only on networks you own or have written
permission to monitor.

Commands:
  python3 shield.py pcap capture.pcap [--learn]   analyze a saved capture
  python3 shield.py listen [--learn]              listen live on UDP 47808
  python3 shield.py report                        build report.html
  python3 shield.py status                        quick summary in the terminal

Add --state FOLDER before the command to keep each building separate, e.g.
  python3 shield.py --state school pcap school.pcap --learn

--learn  records what's normal (the device list) without raising
         "new device" alerts. Use it the first time you monitor a building.
"""
import argparse
import datetime as dt
import html
import ipaddress
import json
import os
import signal
import socket
import struct
import sys

import bacnet

STATE_DIR = "state"
CONFIG_PATH = "config.json"
DEFAULT_CONFIG = {
    "building_name": "Example Building",
    # Writes from these IPs are expected (e.g., the building's own front-end
    # workstation or supervisory controller). Ranges like "10.0.5.0/24" work.
    "trusted_sources": [],
    # Changes outside these hours are raised one severity level.
    "business_hours": {"start": 7, "end": 19, "weekdays_only": True},
}
LEVELS = ["info", "medium", "high"]


# ---------------------------------------------------------------- config/state

def load_config():
    if not os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_CONFIG, f, indent=2)
        print(f"Created {CONFIG_PATH} with default settings. Edit it for your building.")
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


def load_inventory():
    path = os.path.join(STATE_DIR, "inventory.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_inventory(inv):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, "inventory.json"), "w", encoding="utf-8") as f:
        json.dump(inv, f, indent=2)


def append_alert(alert):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, "alerts.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")


def load_alerts():
    path = os.path.join(STATE_DIR, "alerts.jsonl")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# --------------------------------------------------------------------- monitor

class Monitor:
    def __init__(self, config, learn=False):
        self.config = config
        self.learn = learn
        self.inventory = load_inventory()
        self.trusted = [ipaddress.ip_network(s, strict=False)
                        for s in config.get("trusted_sources", [])]
        self.stats = {"packets": 0, "bacnet": 0, "malformed": 0, "not_bacnet": 0, "alerts": 0}
        self.malformed_sources = set()  # alert once per sender, not on every packet

    def _is_trusted(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.trusted)

    def _after_hours(self, when):
        bh = self.config.get("business_hours", {})
        if bh.get("weekdays_only", True) and when.weekday() >= 5:
            return True
        return not (bh.get("start", 7) <= when.hour < bh.get("end", 19))

    def _alert(self, when, severity, title, detail, src_ip):
        alert = {
            "time": when.isoformat(timespec="seconds"),
            "severity": severity,
            "title": title,
            "detail": detail,
            "source_ip": src_ip,
        }
        append_alert(alert)
        self.stats["alerts"] += 1
        print(f"[{severity.upper():6}] {alert['time']}  {title}  ({detail})")

    def process(self, when, src_ip, payload):
        """when: local datetime of the packet. src_ip: sender address."""
        self.stats["packets"] += 1
        try:
            msg = bacnet.decode(payload)
        except (bacnet.MalformedError, IndexError) as exc:
            self.stats["malformed"] += 1
            if src_ip not in self.malformed_sources:
                self.malformed_sources.add(src_ip)
                reason = str(exc) or "message cut short"
                self._alert(when, "info", "Malformed BACnet message",
                            f"{reason} - possible faulty device or probing; "
                            "further ones from this sender are counted, not alerted", src_ip)
            return
        except bacnet.DecodeError:
            self.stats["not_bacnet"] += 1
            return
        self.stats["bacnet"] += 1
        service = msg.get("service")

        if service == "I-Am":
            key = str(msg["device_instance"])
            known = key in self.inventory
            entry = self.inventory.setdefault(key, {
                "device_instance": msg["device_instance"],
                "first_seen": when.isoformat(timespec="seconds"),
            })
            moved = known and entry.get("ip") not in (None, src_ip)
            old_ip = entry.get("ip")
            entry.update({"ip": src_ip, "vendor": msg["vendor"],
                          "vendor_id": msg["vendor_id"],
                          "last_seen": when.isoformat(timespec="seconds")})
            if not known and not self.learn:
                self._alert(when, "medium", "New controller appeared",
                            f"device {key}, {msg['vendor']}, at {src_ip}", src_ip)
            elif moved and not self.learn:
                self._alert(when, "medium", "Controller changed address",
                            f"device {key} moved from {old_ip} to {src_ip}", src_ip)
            return

        if service in bacnet.RISK:
            severity = bacnet.RISK[service]
            reasons = []
            if not self._is_trusted(src_ip):
                reasons.append("from an untrusted address")
                if severity == "info":
                    severity = "medium"
            if self._after_hours(when):
                reasons.append("outside business hours")
                severity = LEVELS[min(LEVELS.index(severity) + 1, 2)]
            target = " ".join(filter(None, [msg.get("object"), msg.get("property")]))
            detail = f"{service}" + (f" on {target}" if target else "")
            if reasons:
                detail += " - " + ", ".join(reasons)
            titles = {
                "WriteProperty": "Setting changed",
                "WritePropertyMultiple": "Settings changed",
                "AtomicWriteFile": "File or program uploaded to a controller",
                "DeviceCommunicationControl": "Controller communication disabled or changed",
                "ReinitializeDevice": "Controller restart requested",
                "CreateObject": "Object created on a controller",
                "DeleteObject": "Object deleted from a controller",
            }
            self._alert(when, severity, titles[service], detail, src_ip)

    def finish(self):
        save_inventory(self.inventory)
        s = self.stats
        print(f"\nDone: {s['packets']} packets, {s['bacnet']} BACnet messages, "
              f"{s['malformed']} malformed, {s['not_bacnet']} not BACnet, {s['alerts']} alerts. "
              f"{len(self.inventory)} controllers in inventory.")


# ----------------------------------------------------------------- pcap reader

def read_pcap(path):
    """Yield (datetime, src_ip, udp_payload) for BACnet/IP packets in a .pcap file."""
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            raise SystemExit("File too short to be a pcap capture.")
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise SystemExit("Not a .pcap file. If you have .pcapng, re-save it as "
                             "'Wireshark/tcpdump - pcap' in Wireshark.")
        nanos = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        if linktype != 1:
            raise SystemExit(f"Unsupported link type {linktype}; capture on an Ethernet interface.")

        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            ts_sec, ts_frac, incl_len, _orig = struct.unpack(endian + "IIII", rec)
            frame = f.read(incl_len)
            when = dt.datetime.fromtimestamp(ts_sec + ts_frac / (1e9 if nanos else 1e6))
            parsed = _parse_frame(frame)
            if parsed:
                yield (when,) + parsed


def _parse_frame(frame):
    if len(frame) < 14:
        return None
    eth_type = int.from_bytes(frame[12:14], "big")
    off = 14
    while eth_type == 0x8100 and len(frame) >= off + 4:  # VLAN tag(s)
        eth_type = int.from_bytes(frame[off + 2:off + 4], "big")
        off += 4
    if eth_type != 0x0800 or len(frame) < off + 20:
        return None  # IPv4 only for now
    ihl = (frame[off] & 0x0F) * 4
    if frame[off + 9] != 17:
        return None  # not UDP
    src_ip = socket.inet_ntoa(frame[off + 12:off + 16])
    udp = off + ihl
    if len(frame) < udp + 8:
        return None
    sport, dport, ulen = struct.unpack("!HHH", frame[udp:udp + 6])
    if bacnet.BACNET_PORT not in (sport, dport):
        return None
    return src_ip, frame[udp + 8:udp + ulen]


# ---------------------------------------------------------------------- report

def build_report(config):
    inv = load_inventory()
    alerts = load_alerts()
    colors = {"high": "#d7263d", "medium": "#e7b416", "info": "#6b7280"}
    counts = {lvl: sum(1 for a in alerts if a["severity"] == lvl) for lvl in LEVELS}
    e = html.escape

    rows_inv = "".join(
        f"<tr><td>{e(str(d['device_instance']))}</td><td>{e(d.get('vendor', ''))}</td>"
        f"<td>{e(d.get('ip', ''))}</td><td>{e(d.get('first_seen', ''))}</td>"
        f"<td>{e(d.get('last_seen', ''))}</td></tr>"
        for d in sorted(inv.values(), key=lambda d: d["device_instance"]))
    rows_alert = "".join(
        f"<tr><td>{e(a['time'])}</td><td><span class='pill' style='background:{colors[a['severity']]}'>"
        f"{e(a['severity'])}</span></td><td>{e(a['title'])}</td><td>{e(a['detail'])}</td>"
        f"<td>{e(a['source_ip'])}</td></tr>"
        for a in sorted(alerts, key=lambda a: a["time"], reverse=True))

    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Building Shield - {e(config['building_name'])}</title>
<style>
 body{{font-family:system-ui,sans-serif;margin:0;background:#f5f6f8;color:#1f2937}}
 header{{background:#111827;color:#fff;padding:18px 24px}} header h1{{margin:0;font-size:20px}}
 main{{padding:20px 24px;max-width:1100px}}
 .cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
 .card{{background:#fff;border-radius:8px;padding:12px 16px;box-shadow:0 1px 3px rgba(0,0,0,.1);min-width:130px}}
 .card b{{display:block;font-size:26px}}
 table{{width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden;
        box-shadow:0 1px 3px rgba(0,0,0,.1);margin-bottom:24px;font-size:14px}}
 th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #eee}} th{{background:#f0f1f4}}
 .pill{{color:#fff;border-radius:10px;padding:2px 8px;font-size:12px}}
 .wrap{{overflow-x:auto}}
</style></head><body>
<header><h1>Building Shield &middot; {e(config['building_name'])}</h1>
<div>Report generated {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}</div></header>
<main>
<div class="cards">
 <div class="card"><b>{len(inv)}</b>controllers</div>
 <div class="card" style="color:{colors['high']}"><b>{counts['high']}</b>high alerts</div>
 <div class="card" style="color:#a16207"><b>{counts['medium']}</b>medium alerts</div>
 <div class="card"><b>{counts['info']}</b>info</div>
</div>
<h2>Alerts</h2><div class="wrap"><table><tr><th>Time</th><th>Severity</th><th>What happened</th>
<th>Detail</th><th>From</th></tr>{rows_alert or '<tr><td colspan=5>No alerts</td></tr>'}</table></div>
<h2>Controller inventory</h2><div class="wrap"><table><tr><th>Device</th><th>Vendor</th><th>IP</th>
<th>First seen</th><th>Last seen</th></tr>{rows_inv or '<tr><td colspan=5>None seen yet</td></tr>'}</table></div>
</main></body></html>"""
    with open("report.html", "w", encoding="utf-8") as f:
        f.write(page)
    print(f"Wrote report.html ({len(inv)} controllers, {len(alerts)} alerts)")


# ------------------------------------------------------------------------ main

def listen(monitor):
    """Passive live mode: receives BACnet broadcasts and traffic sent to this machine.
    For full visibility, capture from a switch mirror (SPAN) port and use pcap mode."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("", bacnet.BACNET_PORT))
    except OSError as exc:
        raise SystemExit(f"Could not listen on UDP {bacnet.BACNET_PORT}: {exc}. "
                         "Is other BACnet software running on this computer?")
    # Treat a service stop (SIGTERM) like Ctrl+C so the inventory is saved.
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    print(f"Listening passively on UDP {bacnet.BACNET_PORT}. Press Ctrl+C to stop.")
    try:
        while True:
            payload, (src_ip, _port) = sock.recvfrom(2048)
            monitor.process(dt.datetime.now(), src_ip, payload)
            if monitor.stats["packets"] % 50 == 0:
                save_inventory(monitor.inventory)
    except KeyboardInterrupt:
        pass
    finally:
        monitor.finish()


def status():
    inv, alerts = load_inventory(), load_alerts()
    print(f"{len(inv)} controllers known, {len(alerts)} alerts recorded.")
    for a in sorted(alerts, key=lambda a: a["time"])[-5:]:
        print(f"  [{a['severity']}] {a['time']} {a['title']}")


def main():
    p = argparse.ArgumentParser(description="Passive BACnet/IP monitor")
    p.add_argument("--state", default="state",
                   help="folder for this building's inventory and alerts (one folder per building)")
    sub = p.add_subparsers(dest="cmd", required=True)
    pc = sub.add_parser("pcap", help="analyze a saved .pcap capture")
    pc.add_argument("file")
    pc.add_argument("--learn", action="store_true", help="build the baseline without new-device alerts")
    ls = sub.add_parser("listen", help="listen live on UDP 47808")
    ls.add_argument("--learn", action="store_true")
    sub.add_parser("report", help="write report.html")
    sub.add_parser("status", help="print a short summary")
    args = p.parse_args()

    global STATE_DIR
    STATE_DIR = args.state
    config = load_config()
    if args.cmd == "pcap":
        monitor = Monitor(config, learn=args.learn)
        for when, src_ip, payload in read_pcap(args.file):
            monitor.process(when, src_ip, payload)
        monitor.finish()
    elif args.cmd == "listen":
        listen(Monitor(config, learn=args.learn))
    elif args.cmd == "report":
        build_report(config)
    elif args.cmd == "status":
        status()


if __name__ == "__main__":
    sys.exit(main())
