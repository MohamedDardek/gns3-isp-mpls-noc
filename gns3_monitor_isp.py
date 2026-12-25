import json
import sqlite3
import sys
import time
import threading
import os
import tempfile
import subprocess
import difflib
import re
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import paramiko
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException
from flask import Flask, jsonify, request, send_from_directory
from flask_sock import Sock
import requests

# =============================================================================
# CONFIGURATION (Supports environment overrides for clean GitHub/multi-PC use)
# =============================================================================

GNS3_VM = {
    "host": os.getenv("GNS3_VM_HOST", "192.168.133.129"),
    "username": os.getenv("GNS3_VM_USER", "gns3"),
    "password": os.getenv("GNS3_VM_PASS", "gns3"),
    "port": int(os.getenv("GNS3_VM_PORT", "22")),
}

GNS3_SERVER = {
    "host": os.getenv("GNS3_SERVER_HOST", "localhost"),
    "port": int(os.getenv("GNS3_SERVER_PORT", "3080")),
    "project_id": None,
}

DEVICE_CREDS = {
    "username": os.getenv("DEVICE_USER", "cisco"),
    "password": os.getenv("DEVICE_PASS", "cisco"),
    "secret": os.getenv("DEVICE_SECRET", "cisco"),
}

POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "45"))
MAX_CONCURRENT_POLLS = int(os.getenv("MAX_CONCURRENT_POLLS", "4"))
CONSECUTIVE_FAILS_FOR_ALERT = int(os.getenv("CONSECUTIVE_FAILS_FOR_ALERT", "2"))

DEVICES = [
    {"id": "core1", "name": "CORE-1", "ip": "192.168.133.11", "type": "router", "role": "Core RR", "zone": "Backbone",
     "platform": "iosxe", "netmiko_type": "cisco_xe", "model": "CSR1000V", "gns3_node_id": None},
    {"id": "core2", "name": "CORE-2", "ip": "192.168.133.12", "type": "router", "role": "Core RR", "zone": "Backbone",
     "platform": "iosxe", "netmiko_type": "cisco_xe", "model": "CSR1000V", "gns3_node_id": None},
    {"id": "core3", "name": "CORE-3", "ip": "192.168.133.13", "type": "router", "role": "Core RR", "zone": "Backbone",
     "platform": "iosxe", "netmiko_type": "cisco_xe", "model": "CSR1000V", "gns3_node_id": None},
    {"id": "pea1", "name": "PE-A1", "ip": "192.168.133.21", "type": "router", "role": "Provider Edge", "zone": "Zone A",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c7200", "gns3_node_id": None},
    {"id": "peb1", "name": "PE-B1", "ip": "192.168.133.22", "type": "router", "role": "Provider Edge", "zone": "Zone B",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c7200", "gns3_node_id": None},
    {"id": "pec1", "name": "PE-C1", "ip": "192.168.133.23", "type": "router", "role": "Provider Edge", "zone": "Zone C",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c7200", "gns3_node_id": None},
    {"id": "cea1", "name": "CE-A1", "ip": "192.168.133.31", "type": "router", "role": "Customer Edge", "zone": "Zone A",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c3745", "gns3_node_id": None},
    {"id": "ceb1", "name": "CE-B1", "ip": "192.168.133.32", "type": "router", "role": "Customer Edge", "zone": "Zone B",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c3745", "gns3_node_id": None},
    {"id": "cec1", "name": "CE-C1", "ip": "192.168.133.33", "type": "router", "role": "Customer Edge", "zone": "Zone C",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c3745", "gns3_node_id": None},
    {"id": "swa1", "name": "SW-A1", "ip": "192.168.133.41", "type": "switch", "role": "Access Switch", "zone": "Zone A",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "IOSv-L2", "gns3_node_id": None},
    {"id": "swb1", "name": "SW-B1", "ip": "192.168.133.42", "type": "switch", "role": "Access Switch", "zone": "Zone B",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "IOSv-L2", "gns3_node_id": None},
    {"id": "swc1", "name": "SW-C1", "ip": "192.168.133.43", "type": "switch", "role": "Access Switch", "zone": "Zone C",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "IOSv-L2", "gns3_node_id": None},
    {"id": "ra1", "name": "R-A1", "ip": "192.168.133.51", "type": "router", "role": "Customer Router", "zone": "Zone A",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c3725", "gns3_node_id": None},
    {"id": "rb1", "name": "R-B1", "ip": "192.168.133.52", "type": "router", "role": "Customer Router", "zone": "Zone B",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c3725", "gns3_node_id": None},
    {"id": "rc1", "name": "R-C1", "ip": "192.168.133.53", "type": "router", "role": "Customer Router", "zone": "Zone C",
     "platform": "ios", "netmiko_type": "cisco_ios", "model": "c3725", "gns3_node_id": None},
]

ALERT_RULES_DEFAULT = [
    {"id": "cpu_high", "metric": "cpu_1min", "operator": ">", "threshold": 80, "severity": "warning"},
    {"id": "cpu_critical", "metric": "cpu_1min", "operator": ">", "threshold": 95, "severity": "critical"},
    {"id": "device_down", "metric": "reachable", "operator": "==", "threshold": 0, "severity": "critical"},
]

# =============================================================================
# JUMP HOST MANAGER
# =============================================================================

class JumpHostManager:
    def __init__(self):
        self.client = None
        self.transport = None
        self.lock = threading.Lock()
        self.connected = False
        self.last_error = None

    def connect(self):
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                GNS3_VM["host"], port=GNS3_VM["port"],
                username=GNS3_VM["username"], password=GNS3_VM["password"],
                timeout=15, banner_timeout=15, auth_timeout=15,
                look_for_keys=False, allow_agent=False,
            )
            self.transport = self.client.get_transport()
            if self.transport:
                self.transport.set_keepalive(30)
            self.connected = True
            self.last_error = None
        except Exception as e:
            self.connected = False
            self.last_error = str(e)
            if self.client:
                try:
                    self.client.close()
                except Exception:
                    pass
            self.client = None
            self.transport = None

    def get_channel(self, target_ip, target_port=22):
        with self.lock:
            if not self.transport or not self.transport.is_active():
                self.connect()
            if not self.transport:
                raise ConnectionError(f"Jump host not connected: {self.last_error}")
            try:
                return self.transport.open_channel("direct-tcpip", (target_ip, target_port), ("127.0.0.1", 0), timeout=15)
            except Exception:
                self.connect()
                if not self.transport:
                    raise ConnectionError(f"Jump host reconnect failed: {self.last_error}")
                return self.transport.open_channel("direct-tcpip", (target_ip, target_port), ("127.0.0.1", 0), timeout=15)

    def close(self):
        with self.lock:
            if self.client:
                try:
                    self.client.close()
                except Exception:
                    pass
            self.client = None
            self.transport = None
            self.connected = False

jump_host = JumpHostManager()

# =============================================================================
# DATABASE
# =============================================================================

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gns3_monitor.db')

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS metrics ('
        'id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, timestamp TEXT, '
        'metric_type TEXT, value REAL, unit TEXT)')
    c.execute('CREATE TABLE IF NOT EXISTS configs ('
        'id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, timestamp TEXT, '
        'config TEXT, version INTEGER)')
    c.execute('CREATE TABLE IF NOT EXISTS scripts ('
        'id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, content TEXT, created_at TEXT)')
    c.execute('CREATE TABLE IF NOT EXISTS alerts ('
        'id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, rule_id TEXT, '
        'severity TEXT, message TEXT, metric_value REAL, threshold REAL, '
        'timestamp TEXT, acknowledged INTEGER DEFAULT 0)')
    c.execute('CREATE TABLE IF NOT EXISTS alert_rules ('
        'id TEXT PRIMARY KEY, metric TEXT, operator TEXT, threshold REAL, '
        'severity TEXT, enabled INTEGER DEFAULT 1)')
    c.execute("SELECT COUNT(*) FROM alert_rules")
    if c.fetchone()[0] == 0:
        for rule in ALERT_RULES_DEFAULT:
            c.execute("INSERT INTO alert_rules VALUES (?,?,?,?,?,1)",
                      (rule["id"], rule["metric"], rule["operator"], rule["threshold"], rule["severity"]))
    conn.commit()
    conn.close()

init_db()

# =============================================================================
# DATA STORE
# =============================================================================

device_cache = {}
cache_lock = threading.Lock()
poll_lock = threading.Lock()
failure_counts = {}
last_poll_time = "Never"
ws_clients = set()
ws_lock = threading.Lock()

# =============================================================================
# POLLING & PARSING
# =============================================================================

def parse_uptime(text):
    if not text:
        return None
    m = re.search(r'uptime is\s+(.+)', text, re.IGNORECASE)
    if m:
        return m.group(1).strip()
    m = re.search(r'uptime\s*:\s*(.+)', text, re.IGNORECASE)
    if m:
        return m.group(1).strip()
    line = text.strip().split('\n')[0]
    return line[:60] if line else None

def parse_cpu(text):
    if not text:
        return None
    m = re.search(r'one minute:\s*(\d+)%', text)
    if m:
        return int(m.group(1))
    m = re.search(r'five minutes:\s*(\d+)%', text)
    if m:
        return int(m.group(1))
    m = re.search(r'(\d+)%', text)
    if m:
        return int(m.group(1))
    return None

def parse_memory(text):
    if not text:
        return None
    m = re.search(r'^\s*Processor\s+[0-9A-Fa-f]+\s+(\d+)\s+(\d+)\s+(\d+)', text, re.MULTILINE | re.IGNORECASE)
    if m:
        total = int(m.group(1))
        used = int(m.group(2))
        free = int(m.group(3))
        denom = total if total > 0 else (used + free)
        if denom > 0:
            return {"used": used, "free": free, "total": denom, "percent": round(used / denom * 100, 1)}
    m = re.search(r'Used(?:\(b\))?:\s*(\d+).*?Free(?:\(b\))?:\s*(\d+)', text, re.IGNORECASE | re.DOTALL)
    if m:
        used = int(m.group(1))
        free = int(m.group(2))
        total = used + free
        if total > 0:
            return {"used": used, "free": free, "total": total, "percent": round(used / total * 100, 1)}
    return None

def parse_interfaces(text):
    if not text:
        return {"total": 0, "up": 0}
    up_count = len(re.findall(r'\bup\s+up\b', text, re.IGNORECASE))
    all_count = 0
    for line in text.splitlines():
        if re.search(r'(Ethernet|Serial|Loopback|Vlan|Gigabit|Fast|Tun|Dialer)', line, re.IGNORECASE):
            all_count += 1
    return {"total": max(all_count, 0), "up": up_count}

def poll_device(device, retries=2):
    result = {
        "id": device["id"], "name": device["name"], "ip": device["ip"],
        "type": device["type"], "role": device.get("role", ""), "zone": device.get("zone", ""),
        "platform": device["platform"], "model": device["model"],
        "gns3_node_id": device.get("gns3_node_id"),
        "timestamp": datetime.now().isoformat(),
        "reachable": False, "metrics": {}, "interfaces": {"total": 0, "up": 0},
        "raw": {}, "error": None,
    }

    last_err = None
    for attempt in range(retries):
        channel = None
        conn = None
        try:
            channel = jump_host.get_channel(device["ip"])
            conn = ConnectHandler(
                device_type=device["netmiko_type"],
                host=device["ip"],
                username=DEVICE_CREDS["username"],
                password=DEVICE_CREDS["password"],
                secret=DEVICE_CREDS["secret"],
                sock=channel,
                timeout=25, banner_timeout=25, conn_timeout=25, auth_timeout=25,
            )
            conn.enable()
            cmds = {
                "version": "show version | include uptime",
                "cpu": "show processes cpu | include CPU utilization",
                "memory": "show memory statistics",
                "interfaces": "show ip interface brief",
            }
            outputs = {}
            for key, cmd in cmds.items():
                try:
                    outputs[key] = conn.send_command(cmd, read_timeout=18)
                except Exception as e:
                    outputs[key] = f"Error: {e}"
            conn.disconnect()
            conn = None
            channel = None

            result["reachable"] = True
            result["error"] = None
            result["raw"] = outputs
            result["metrics"]["uptime"] = parse_uptime(outputs.get("version"))
            cpu = parse_cpu(outputs.get("cpu"))
            if cpu is not None:
                result["metrics"]["cpu_1min"] = cpu
            mem = parse_memory(outputs.get("memory"))
            if mem:
                result["metrics"]["used_memory"] = mem["used"]
                result["metrics"]["free_memory"] = mem["free"]
                result["metrics"]["memory_percent"] = mem["percent"]
            result["interfaces"] = parse_interfaces(outputs.get("interfaces"))

            conn_db = sqlite3.connect(DB_PATH)
            c = conn_db.cursor()
            ts = result["timestamp"]
            if cpu is not None:
                c.execute("INSERT INTO metrics (device_id, timestamp, metric_type, value, unit) VALUES (?,?,?,?,?)",
                          (device["id"], ts, "cpu_1min", cpu, "percent"))
            if mem:
                c.execute("INSERT INTO metrics (device_id, timestamp, metric_type, value, unit) VALUES (?,?,?,?,?)",
                          (device["id"], ts, "memory_used", mem["percent"], "percent"))
            conn_db.commit()
            conn_db.close()
            return result
        except (NetmikoTimeoutException, NetmikoAuthenticationException,
                paramiko.ssh_exception.NoValidConnectionsError,
                paramiko.ssh_exception.AuthenticationException,
                ConnectionError) as e:
            last_err = str(e)
        except Exception as e:
            last_err = f"Unexpected: {str(e)}"
        finally:
            if conn:
                try:
                    conn.disconnect()
                except Exception:
                    pass
            if channel:
                try:
                    channel.close()
                except Exception:
                    pass
        if attempt < retries - 1:
            time.sleep(2)

    result["error"] = last_err
    return result

def poll_all_devices():
    global last_poll_time
    if not poll_lock.acquire(blocking=False):
        return list(device_cache.values())
    try:
        results = {}
        with ThreadPoolExecutor(max_workers=MAX_CONCURRENT_POLLS) as executor:
            future_map = {executor.submit(poll_device, dev): dev for dev in DEVICES}
            for future, dev in future_map.items():
                try:
                    res = future.result()
                except Exception as e:
                    res = {
                        "id": dev["id"], "name": dev["name"], "ip": dev["ip"],
                        "type": dev["type"], "role": dev.get("role", ""), "zone": dev.get("zone", ""),
                        "platform": dev["platform"], "model": dev["model"],
                        "gns3_node_id": dev.get("gns3_node_id"),
                        "timestamp": datetime.now().isoformat(),
                        "reachable": False, "metrics": {}, "interfaces": {"total": 0, "up": 0},
                        "raw": {}, "error": str(e),
                    }
                if res["reachable"]:
                    failure_counts[dev["id"]] = 0
                else:
                    failure_counts[dev["id"]] = failure_counts.get(dev["id"], 0) + 1
                res["consecutive_failures"] = failure_counts[dev["id"]]
                results[dev["ip"]] = res

        ordered = [results[d["ip"]] for d in DEVICES if d["ip"] in results]
        with cache_lock:
            device_cache.clear()
            device_cache.update(results)
            last_poll_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        check_alerts(ordered)
        broadcast({"type": "auto_poll", "data": ordered})
        return ordered
    finally:
        poll_lock.release()

def background_poller():
    poll_all_devices()
    while True:
        time.sleep(POLL_INTERVAL)
        poll_all_devices()

# =============================================================================
# ALERT ENGINE (with debouncing & auto-resolve on recovery)
# =============================================================================

class AlertEngine:
    def __init__(self):
        self.last_alert_times = {}
        self._lock = threading.Lock()

    def get_rules(self):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT id, metric, operator, threshold, severity, enabled FROM alert_rules")
        rows = c.fetchall()
        conn.close()
        return [{"id": r[0], "metric": r[1], "operator": r[2], "threshold": r[3], "severity": r[4], "enabled": bool(r[5])} for r in rows]

    def get_alerts(self, limit=50, unacknowledged_only=False):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        query = "SELECT id, device_id, rule_id, severity, message, timestamp, acknowledged FROM alerts"
        if unacknowledged_only:
            query += " WHERE acknowledged=0"
        query += " ORDER BY timestamp DESC LIMIT ?"
        c.execute(query, (limit,))
        rows = c.fetchall()
        conn.close()
        return [{"id": r[0], "device_id": r[1], "rule_id": r[2], "severity": r[3],
                 "message": r[4], "timestamp": r[5], "acknowledged": bool(r[6])} for r in rows]

    def acknowledge(self, alert_id):
        conn = sqlite3.connect(DB_PATH)
        conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        conn.commit()
        conn.close()

    def acknowledge_all(self):
        conn = sqlite3.connect(DB_PATH)
        conn.execute("UPDATE alerts SET acknowledged=1 WHERE acknowledged=0")
        conn.commit()
        conn.close()

    def update_rule(self, rule_id, enabled, threshold=None):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        if threshold is not None:
            c.execute("UPDATE alert_rules SET enabled=?, threshold=? WHERE id=?", (1 if enabled else 0, threshold, rule_id))
        else:
            c.execute("UPDATE alert_rules SET enabled=? WHERE id=?", (1 if enabled else 0, rule_id))
        conn.commit()
        conn.close()

    def _cleanup_old_alerts(self, max_age_seconds=3600):
        with self._lock:
            now = time.time()
            stale_keys = [k for k, v in self.last_alert_times.items() if now - v > max_age_seconds]
            for k in stale_keys:
                del self.last_alert_times[k]

alert_engine = AlertEngine()

def check_alerts(device_data):
    rules = alert_engine.get_rules()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    for device in device_data:
        if device["reachable"]:
            c.execute("UPDATE alerts SET acknowledged=1 WHERE device_id=? AND rule_id='device_down' AND acknowledged=0",
                      (device["id"],))
            conn.commit()

        for rule in rules:
            if not rule["enabled"]:
                continue
            value = None
            if rule["metric"] == "reachable":
                value = 1 if device["reachable"] else 0
            else:
                value = device["metrics"].get(rule["metric"])
            if value is None:
                continue

            triggered = False
            if rule["operator"] == ">" and value > rule["threshold"]:
                triggered = True
            elif rule["operator"] == "==" and value == rule["threshold"]:
                triggered = True

            if triggered and rule["id"] == "device_down":
                if device.get("consecutive_failures", 1) < CONSECUTIVE_FAILS_FOR_ALERT:
                    continue

            if triggered:
                alert_key = f"{device['id']}_{rule['id']}"
                now = time.time()
                with alert_engine._lock:
                    if alert_key in alert_engine.last_alert_times:
                        if now - alert_engine.last_alert_times[alert_key] < 300:
                            continue
                    alert_engine.last_alert_times[alert_key] = now
                message = f"{device['name']}: {rule['metric']} is {value} (threshold: {rule['threshold']})"
                c.execute("INSERT INTO alerts (device_id, rule_id, severity, message, metric_value, threshold, timestamp) VALUES (?,?,?,?,?,?,?)",
                          (device["id"], rule["id"], rule["severity"], message, value, rule["threshold"], datetime.now().isoformat()))
                conn.commit()
    conn.close()
    alert_engine._cleanup_old_alerts()

# =============================================================================
# SSH CONFIG COLLECTOR (via jump host)
# =============================================================================

def ssh_get_config(device):
    result = {"success": False, "config": "", "error": ""}
    channel = None
    conn = None
    try:
        channel = jump_host.get_channel(device["ip"])
        conn = ConnectHandler(
            device_type=device["netmiko_type"],
            host=device["ip"],
            username=DEVICE_CREDS["username"],
            password=DEVICE_CREDS["password"],
            secret=DEVICE_CREDS["secret"],
            sock=channel,
            timeout=25, banner_timeout=25,
        )
        conn.enable()
        output = conn.send_command("show running-config", read_timeout=30)
        conn.disconnect()
        conn = None
        channel = None
        result["config"] = output
        result["success"] = True
        conn_db = sqlite3.connect(DB_PATH)
        c = conn_db.cursor()
        c.execute("SELECT COALESCE(MAX(version),0)+1 FROM configs WHERE device_id=?", (device["id"],))
        version = c.fetchone()[0]
        c.execute("INSERT INTO configs (device_id, timestamp, config, version) VALUES (?,?,?,?)",
                  (device["id"], datetime.now().isoformat(), output, version))
        conn_db.commit()
        result["version"] = version
        conn_db.close()
    except Exception as e:
        result["error"] = str(e)
    finally:
        if conn:
            try:
                conn.disconnect()
            except Exception:
                pass
        if channel:
            try:
                channel.close()
            except Exception:
                pass
    return result

def get_config_versions(device_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, timestamp, version FROM configs WHERE device_id=? ORDER BY version DESC", (device_id,))
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "timestamp": r[1], "version": r[2]} for r in rows]

def get_config_by_id(config_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT config FROM configs WHERE id=?", (config_id,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else ""

def compute_config_diff(config_a, config_b):
    lines_a = config_a.splitlines()
    lines_b = config_b.splitlines()
    diff = list(difflib.unified_diff(lines_a, lines_b, lineterm='', n=3))
    result = []
    for line in diff:
        if line.startswith('---') or line.startswith('+++') or line.startswith('@@'):
            result.append({"type": "header", "text": line})
        elif line.startswith('+'):
            result.append({"type": "added", "text": line[1:]})
        elif line.startswith('-'):
            result.append({"type": "removed", "text": line[1:]})
        else:
            result.append({"type": "context", "text": line[1:] if line.startswith(' ') else line})
    return result

# =============================================================================
# GNS3 API CLIENT
# =============================================================================

class GNS3Client:
    def __init__(self, host, port):
        self.base_url = f"http://{host}:{port}/v2"
        self.project_id = GNS3_SERVER.get("project_id")
        self.project_name = None

    def _request(self, method, endpoint, data=None):
        url = f"{self.base_url}{endpoint}"
        try:
            if method == "GET":
                resp = requests.get(url, timeout=10)
            elif method == "POST":
                resp = requests.post(url, json=data, timeout=10)
            else:
                return {}
            resp.raise_for_status()
            return resp.json() if resp.text else {}
        except Exception as e:
            return {"error": str(e)}

    def get_version(self):
        return self._request("GET", "/version")

    def get_projects(self):
        return self._request("GET", "/projects")

    def get_project_nodes(self, project_id):
        return self._request("GET", f"/projects/{project_id}/nodes")

    def start_node(self, project_id, node_id):
        return self._request("POST", f"/projects/{project_id}/nodes/{node_id}/start")

    def stop_node(self, project_id, node_id):
        return self._request("POST", f"/projects/{project_id}/nodes/{node_id}/stop")

    def reload_node(self, project_id, node_id):
        self.stop_node(project_id, node_id)
        time.sleep(2)
        return self.start_node(project_id, node_id)

    def auto_discover(self):
        global GNS3_SERVER
        self.project_name = None

        if not self.project_id:
            projects = self.get_projects()
            if isinstance(projects, list) and len(projects) > 0:
                open_projects = [p for p in projects if isinstance(p, dict) and p.get("status") == "opened"]
                target = open_projects[0] if open_projects else projects[0]
                if isinstance(target, dict) and "project_id" in target:
                    self.project_id = target["project_id"]
                    self.project_name = target.get("name")
                    GNS3_SERVER["project_id"] = self.project_id
                    print(f"[GNS3] Discovered project: {self.project_name} ({self.project_id})")
            elif isinstance(projects, dict) and "error" in projects:
                print(f"[GNS3] Failed to list projects: {projects['error']}")

        if not self.project_id:
            print("[GNS3] No project found")
            return

        nodes = self.get_project_nodes(self.project_id)
        if isinstance(nodes, dict) and "error" in nodes:
            print(f"[GNS3] Failed to get nodes for project {self.project_id}: {nodes['error']}")
            return

        if isinstance(nodes, list):
            mapped = 0
            for device in DEVICES:
                dev_name_clean = device["name"].lower().replace('-', '').replace('_', '')
                matched_node_id = None
                for n in nodes:
                    if not isinstance(n, dict) or "name" not in n:
                        continue
                    node_name_clean = n["name"].lower().replace('-', '').replace('_', '')
                    if dev_name_clean == node_name_clean:
                        matched_node_id = n["node_id"]
                        break
                    if len(dev_name_clean) >= 3 and len(node_name_clean) >= 3:
                        if dev_name_clean in node_name_clean or node_name_clean in dev_name_clean:
                            matched_node_id = n["node_id"]
                if matched_node_id:
                    device["gns3_node_id"] = matched_node_id
                    mapped += 1
            print(f"[GNS3] Mapped {mapped}/{len(DEVICES)} devices to GNS3 nodes")

gns3_client = GNS3Client(GNS3_SERVER["host"], GNS3_SERVER["port"])

# =============================================================================
# SCRIPT ENGINE
# =============================================================================

class ScriptEngine:
    def save_script(self, name, content):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO scripts (name, content, created_at) VALUES (?,?,?)",
                  (name, content, datetime.now().isoformat()))
        conn.commit()
        script_id = c.lastrowid
        conn.close()
        return script_id

    def update_script(self, script_id, name, content):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("UPDATE scripts SET name=?, content=? WHERE id=?",
                  (name, content, script_id))
        conn.commit()
        updated = c.rowcount > 0
        conn.close()
        return updated

    def get_scripts(self):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT id, name, created_at FROM scripts ORDER BY created_at DESC")
        scripts = [{"id": r[0], "name": r[1], "created_at": r[2]} for r in c.fetchall()]
        conn.close()
        return scripts

    def get_script(self, script_id):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT name, content FROM scripts WHERE id=?", (script_id,))
        row = c.fetchone()
        conn.close()
        return (row[0], row[1]) if row else (None, None)

    def execute_script(self, content, target_devices, ws=None):
        target_devs = [d for d in DEVICES if d['id'] in target_devices]
        injected = f'''
import sys
import json
import traceback

DEVICES = {repr(target_devs)}
DEVICE_CREDS = {repr(DEVICE_CREDS)}
GNS3_VM = {repr(GNS3_VM)}

def log(message, type="info"):
    tag = f"[[{{type.upper()}}]] {{message}}"
    print(tag, flush=True)
    sys.stdout.flush()

def _connect_device(device):
    import paramiko
    from netmiko import ConnectHandler
    log(f"Connecting to {{device['name']}} ({{device['ip']}}) via jump host {{GNS3_VM['host']}}...")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        GNS3_VM["host"],
        username=GNS3_VM["username"],
        password=GNS3_VM["password"],
        timeout=20,
        look_for_keys=False,
        allow_agent=False
    )
    transport = client.get_transport()
    channel = transport.open_channel("direct-tcpip", (device["ip"], 22), ("127.0.0.1", 0))
    conn = ConnectHandler(
        device_type=device.get("netmiko_type", "cisco_ios"),
        host=device["ip"],
        username=DEVICE_CREDS["username"],
        password=DEVICE_CREDS["password"],
        secret=DEVICE_CREDS["secret"],
        sock=channel,
        timeout=300,
        banner_timeout=30,
        conn_timeout=30,
        auth_timeout=30,
    )
    conn.enable()
    return conn, client

def send_command(device_id, command):
    dev = next((d for d in DEVICES if d["id"] == device_id), None)
    if not dev:
        log(f"Device {{device_id}} not found", "error")
        return None
    try:
        log(f"Sending command to {{dev['name']}}: {{command[:60]}}")
        conn, client = _connect_device(dev)
        out = conn.send_command(command, read_timeout=60)
        conn.disconnect()
        client.close()
        return out
    except Exception as e:
        log(f"SSH error on {{device_id}}: {{str(e)}}", "error")
        log(traceback.format_exc(), "error")
        return None

def send_config(device_id, commands):
    dev = next((d for d in DEVICES if d["id"] == device_id), None)
    if not dev:
        log(f"Device {{device_id}} not found", "error")
        return None
    conn = None
    client = None
    out = None
    try:
        log(f"Pushing config to {{dev['name']}}...")
        conn, client = _connect_device(dev)
        if isinstance(commands, str):
            raw_lines = commands.replace("\\r\\n", "\\n").split("\\n")
            commands = [line.strip() for line in raw_lines
                        if line.strip()
                        and not line.strip().startswith('#')
                        and line.strip().lower() != 'end']
            log(f"Parsed {{len(commands)}} config lines")
        out = conn.send_config_set(commands, read_timeout=300, cmd_verify=False, exit_config_mode=False)
        log("Config set sent, saving...")
    except Exception as e:
        log(f"Config error on {{device_id}}: {{str(e)}}", "error")
        log(traceback.format_exc(), "error")
        try:
            if conn: conn.disconnect()
        except Exception:
            pass
        try:
            if client: client.close()
        except Exception:
            pass
        return None

    import time as _t
    saved = False
    try:
        try:
            conn.exit_config_mode()
        except Exception:
            pass
        conn.save_config()
        log("Config saved", "success")
        saved = True
    except Exception:
        pass
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass
        try:
            client.close()
        except Exception:
            pass

    if not saved:
        log("Socket closed after config push (normal on Dynamips/IOSv-L2). Reconnecting in 30 s to save...", "warning")
        _t.sleep(30)
        try:
            conn2, client2 = _connect_device(dev)
            conn2.send_command_timing("write memory", read_timeout=15, last_read=2.0)
            log("Config saved (via reconnect)", "success")
            conn2.disconnect()
            client2.close()
        except Exception as e2:
            log(f"Warning: could not save to NVRAM ({{e2}}) — running config applied but not persisted", "warning")

    return out if out else "Config applied successfully"
'''
        full_script = injected + "\n" + content
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False, encoding='utf-8') as f:
            f.write(full_script)
            temp_path = f.name

        all_output = []
        success = False
        returncode = -1

        try:
            proc = subprocess.Popen(
                [sys.executable, '-u', temp_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            kill_timer = threading.Timer(900.0, proc.kill)
            kill_timer.start()
            try:
                for raw_line in proc.stdout:
                    line = raw_line.rstrip()
                    all_output.append(line)
                    if ws is not None:
                        try:
                            ws.send(json.dumps({"type": "script_line", "data": line}))
                        except Exception:
                            pass
            finally:
                kill_timer.cancel()

            proc.wait()
            success = proc.returncode == 0
            returncode = proc.returncode
        except Exception as e:
            error_msg = f"Execution error: {str(e)}\n{traceback.format_exc()}"
            all_output.append(error_msg)
            if ws is not None:
                try:
                    ws.send(json.dumps({"type": "script_line", "data": f"[[ERROR]] {error_msg}"}))
                except Exception:
                    pass
        finally:
            try:
                os.unlink(temp_path)
            except Exception:
                pass

        output = '\n'.join(all_output)
        return {"success": success, "output": output, "returncode": returncode}

    def delete_script(self, script_id):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("DELETE FROM scripts WHERE id=?", (script_id,))
        conn.commit()
        deleted = c.rowcount > 0
        conn.close()
        return deleted

script_engine = ScriptEngine()


def broadcast(message):
    with ws_lock:
        dead = set()
        for ws in ws_clients:
            try:
                ws.send(json.dumps(message))
            except Exception:
                dead.add(ws)
        for ws in dead:
            ws_clients.discard(ws)

# =============================================================================
# FLASK APP
# =============================================================================

app = Flask(__name__, static_folder='.')
sock = Sock(app)

@app.route("/")
def index():
    return send_from_directory('.', 'dashboard.html')

@app.route("/api/devices")
def api_devices():
    with cache_lock:
        return jsonify([
            {
                "id": dev["id"], "name": dev["name"], "ip": dev["ip"],
                "type": dev["type"], "role": dev.get("role", ""), "zone": dev.get("zone", ""),
                "platform": dev["platform"], "model": dev["model"],
                "gns3_node_id": dev.get("gns3_node_id"),
                **device_cache.get(dev["ip"], {
                    "reachable": False, "metrics": {}, "interfaces": {"total": 0, "up": 0},
                    "raw": {}, "error": "Waiting for first poll...", "timestamp": None,
                    "consecutive_failures": 0,
                })
            }
            for dev in DEVICES
        ])

@app.route("/api/devices/<device_id>/metrics")
def api_device_metrics(device_id):
    limit = request.args.get("limit", 50, type=int)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT timestamp, metric_type, value, unit FROM metrics WHERE device_id=? ORDER BY timestamp DESC LIMIT ?",
              (device_id, limit))
    rows = c.fetchall()
    conn.close()
    return jsonify([{"timestamp": r[0], "metric": r[1], "value": r[2], "unit": r[3]} for r in rows])

@app.route("/api/devices/<device_id>/config")
def api_device_config(device_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, timestamp, config, version FROM configs WHERE device_id=? ORDER BY version DESC LIMIT 1", (device_id,))
    row = c.fetchone()
    conn.close()
    if row:
        return jsonify({"id": row[0], "timestamp": row[1], "config": row[2], "version": row[3]})
    return jsonify({"id": None, "timestamp": None, "config": "", "version": None})

@app.route("/api/configs/<int:config_id>")
def api_get_config_by_id(config_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, device_id, timestamp, config, version FROM configs WHERE id=?", (config_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Config not found"}), 404
    return jsonify({"id": row[0], "device_id": row[1], "timestamp": row[2], "config": row[3], "version": row[4]})

@app.route("/api/devices/<device_id>/refresh-config", methods=["POST"])
def api_refresh_config(device_id):
    device = next((d for d in DEVICES if d["id"] == device_id), None)
    if not device:
        return jsonify({"error": "Device not found"}), 404
    result = ssh_get_config(device)
    return jsonify(result)

@app.route("/api/devices/<device_id>/config/versions")
def api_config_versions(device_id):
    return jsonify(get_config_versions(device_id))

@app.route("/api/devices/<device_id>/config/versions/<int:version_id>", methods=["DELETE"])
def api_delete_config_version(device_id, version_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM configs WHERE id=? AND device_id=?", (version_id, device_id))
    conn.commit()
    deleted = c.rowcount > 0
    conn.close()
    if deleted:
        return jsonify({"success": True, "message": "Config version deleted"})
    return jsonify({"error": "Config version not found"}), 404

@app.route("/api/devices/<device_id>/config/clear", methods=["POST"])
def api_clear_device_configs(device_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM configs WHERE device_id=?", (device_id,))
    conn.commit()
    count = c.rowcount
    conn.close()
    return jsonify({"success": True, "message": f"Deleted {count} config versions for {device_id}"})

@app.route("/api/configs/diff", methods=["POST"])
def api_diff_configs():
    data = request.get_json() or {}
    config_a_id = data.get("config_a_id")
    config_b_id = data.get("config_b_id")
    if not config_a_id or not config_b_id:
        return jsonify({"error": "Missing config IDs"}), 400
    config_a = get_config_by_id(config_a_id)
    config_b = get_config_by_id(config_b_id)
    if not config_a or not config_b:
        return jsonify({"error": "Config not found"}), 404
    return jsonify({"diff": compute_config_diff(config_a, config_b)})

@app.route("/api/gns3/status")
def api_gns3_status():
    version = gns3_client.get_version()
    if isinstance(version, dict) and "error" in version:
        return jsonify({
            "connected": False,
            "error": f"Cannot reach GNS3 server at {GNS3_SERVER['host']}:{GNS3_SERVER['port']} — {version['error']}"
        })

    if not gns3_client.project_id:
        gns3_client.auto_discover()

    if not gns3_client.project_id:
        return jsonify({
            "connected": False,
            "error": "GNS3 server is reachable, but no project is open. Open your ISP lab project in GNS3 and click Re-discover Nodes."
        })

    nodes = gns3_client.get_project_nodes(gns3_client.project_id)
    if isinstance(nodes, dict) and "error" in nodes:
        old_id = gns3_client.project_id
        gns3_client.project_id = None
        gns3_client.project_name = None
        gns3_client.auto_discover()

        if not gns3_client.project_id:
            gns3_client.project_id = old_id
            return jsonify({
                "connected": False,
                "error": f"Previous project {old_id} is no longer accessible. Rediscovery failed: {nodes['error']}"
            })

        nodes = gns3_client.get_project_nodes(gns3_client.project_id)
        if isinstance(nodes, dict) and "error" in nodes:
            return jsonify({
                "connected": False,
                "error": f"Rediscovered project {gns3_client.project_id}, but cannot read nodes: {nodes['error']}"
            })

    if not isinstance(nodes, list):
        return jsonify({"connected": False, "error": "Invalid response from GNS3 API when listing nodes"})

    mapped_count = sum(1 for d in DEVICES if d.get("gns3_node_id"))
    return jsonify({
        "connected": True,
        "project_id": gns3_client.project_id,
        "project_name": getattr(gns3_client, 'project_name', None),
        "gns3_version": version.get("version") if isinstance(version, dict) else None,
        "nodes": [{"name": n.get("name"), "node_id": n.get("node_id"), "status": n.get("status")} for n in nodes if isinstance(n, dict)],
        "mapped_devices": mapped_count,
        "total_devices": len(DEVICES)
    })

@app.route("/api/gns3/nodes/<node_id>/<action>", methods=["POST"])
def api_gns3_action(node_id, action):
    if not gns3_client.project_id:
        gns3_client.auto_discover()
        if not gns3_client.project_id:
            return jsonify({"error": "GNS3 not connected — no open project found"}), 400

    if action == "start":
        result = gns3_client.start_node(gns3_client.project_id, node_id)
    elif action == "stop":
        result = gns3_client.stop_node(gns3_client.project_id, node_id)
    elif action == "reload":
        result = gns3_client.reload_node(gns3_client.project_id, node_id)
    else:
        return jsonify({"error": "Invalid action"}), 400
    return jsonify(result)

@app.route("/api/gns3/discover", methods=["POST"])
def api_gns3_discover():
    for d in DEVICES:
        d["gns3_node_id"] = None
    old_id = gns3_client.project_id
    gns3_client.project_id = None
    gns3_client.project_name = None
    gns3_client.auto_discover()

    success = bool(gns3_client.project_id)
    return jsonify({
        "success": success,
        "project_id": gns3_client.project_id,
        "project_name": getattr(gns3_client, 'project_name', None),
        "mapped": {d["id"]: d.get("gns3_node_id") for d in DEVICES},
        "previous_project_id": old_id
    })

@app.route("/api/alerts/rules")
def api_alert_rules():
    return jsonify(alert_engine.get_rules())

@app.route("/api/alerts/rules/<rule_id>", methods=["PUT"])
def api_update_rule(rule_id):
    data = request.get_json() or {}
    alert_engine.update_rule(rule_id, data.get("enabled", True), data.get("threshold"))
    return jsonify({"success": True})

@app.route("/api/alerts")
def api_alerts():
    limit = request.args.get("limit", 50, type=int)
    unacknowledged = request.args.get("unacknowledged", "false").lower() == "true"
    return jsonify(alert_engine.get_alerts(limit, unacknowledged))

@app.route("/api/alerts/<int:alert_id>/acknowledge", methods=["POST"])
def api_acknowledge_alert(alert_id):
    alert_engine.acknowledge(alert_id)
    return jsonify({"success": True})

@app.route("/api/alerts/acknowledge-all", methods=["POST"])
def api_acknowledge_all_alerts():
    alert_engine.acknowledge_all()
    return jsonify({"success": True})

@app.route("/api/scripts")
def api_scripts():
    return jsonify(script_engine.get_scripts())

@app.route("/api/scripts", methods=["POST"])
def api_create_script():
    data = request.get_json() or {}
    script_id = script_engine.save_script(data.get("name", "untitled"), data.get("content", ""))
    return jsonify({"success": True, "id": script_id})

@app.route("/api/scripts/<int:script_id>")
def api_get_script(script_id):
    name, content = script_engine.get_script(script_id)
    if content is None:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"id": script_id, "name": name, "content": content})

@app.route("/api/scripts/<int:script_id>", methods=["PUT"])
def api_update_script(script_id):
    data = request.get_json() or {}
    updated = script_engine.update_script(script_id, data.get("name", ""), data.get("content", ""))
    if updated:
        return jsonify({"success": True, "message": "Script updated"})
    return jsonify({"error": "Script not found"}), 404

@app.route("/api/scripts/<int:script_id>", methods=["DELETE"])
def api_delete_script(script_id):
    deleted = script_engine.delete_script(script_id)
    if deleted:
        return jsonify({"success": True, "message": "Script deleted"})
    return jsonify({"error": "Script not found"}), 404

@app.route("/api/scripts/execute", methods=["POST"])
def api_execute_script():
    data = request.get_json() or {}
    if data.get("save") and data.get("save_name"):
        script_engine.save_script(data["save_name"], data.get("content", ""))
    content = data.get("content", "")
    if data.get("script_id"):
        _, content = script_engine.get_script(data["script_id"])
        if content is None:
            return jsonify({"error": "Script not found"}), 404
    result = script_engine.execute_script(content, data.get("target_devices", []))
    return jsonify(result)

@app.route("/api/poll", methods=["POST"])
def api_poll():
    threading.Thread(target=poll_all_devices, daemon=True).start()
    return jsonify({"status": "poll triggered"})

@app.route("/api/health")
def api_health():
    return jsonify({
        "status": "ok",
        "last_poll": last_poll_time,
        "poll_interval": POLL_INTERVAL,
        "max_concurrent_polls": MAX_CONCURRENT_POLLS,
        "jump_host": GNS3_VM["host"],
        "jump_host_connected": jump_host.connected,
        "jump_host_error": jump_host.last_error,
        "gns3_server": f"{GNS3_SERVER['host']}:{GNS3_SERVER['port']}",
    })

# =============================================================================
# WEBSOCKET
# =============================================================================

@sock.route("/ws")
def websocket(ws):
    with ws_lock:
        ws_clients.add(ws)
    try:
        while True:
            msg_raw = ws.receive()
            if not msg_raw:
                break
            try:
                data = json.loads(msg_raw)
            except json.JSONDecodeError:
                continue
            action = data.get("action")
            if action == "poll":
                threading.Thread(target=poll_all_devices, daemon=True).start()
            elif action == "get_config":
                device = next((d for d in DEVICES if d["id"] == data.get("device_id")), None)
                if device:
                    result = ssh_get_config(device)
                    ws.send(json.dumps({"type": "config_result", "device_id": data.get("device_id"), "data": result}))
            elif action == "execute_script":
                content = data.get("content", "")
                if data.get("script_id"):
                    _, content = script_engine.get_script(data["script_id"])
                    if content is None:
                        ws.send(json.dumps({"type": "script_complete",
                                            "data": {"success": False, "output": "Script not found", "returncode": -1}}))
                        continue
                ws.send(json.dumps({"type": "script_start", "data": "Executing..."}))
                result = script_engine.execute_script(content, data.get("target_devices", []), ws=ws)
                ws.send(json.dumps({"type": "script_complete", "data": result}))
            elif action == "gns3_action":
                node_id = data.get("node_id")
                g_action = data.get("gns3_action")
                if not gns3_client.project_id:
                    gns3_client.auto_discover()
                if gns3_client.project_id and node_id:
                    if g_action == "start":
                        gns3_client.start_node(gns3_client.project_id, node_id)
                    elif g_action == "stop":
                        gns3_client.stop_node(gns3_client.project_id, node_id)
                    elif g_action == "reload":
                        gns3_client.reload_node(gns3_client.project_id, node_id)
                    ws.send(json.dumps({"type": "gns3_action_complete", "node_id": node_id, "action": g_action}))
            elif action == "subscribe":
                pass
    except Exception:
        pass
    finally:
        with ws_lock:
            ws_clients.discard(ws)

# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    print("=" * 70)
    print("  GNS3 ISP MPLS NOC Command Center (Flask + WebSockets)")
    print("=" * 70)
    print(f"  GNS3 VM Jump Host    : {GNS3_VM['host']} ({GNS3_VM['username']})")
    print(f"  GNS3 API             : {GNS3_SERVER['host']}:{GNS3_SERVER['port']}")
    print(f"  Devices              : {len(DEVICES)} (max {MAX_CONCURRENT_POLLS} concurrent SSH polls)")
    print(f"  Poll interval        : {POLL_INTERVAL}s (alert after {CONSECUTIVE_FAILS_FOR_ALERT} consecutive fails)")
    print("-" * 70)
    print("  Starting background poller...")
    poller = threading.Thread(target=background_poller, daemon=True)
    poller.start()
    print("  Web server running at http://localhost:8080")
    print("  Press CTRL+C to stop")
    print("=" * 70)
    app.run(host="0.0.0.0", port=8080, threaded=True, debug=False, use_reloader=False)
