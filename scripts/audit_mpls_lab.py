"""
ISP 3-Zone MPLS L3VPN - 28-Point Automated Verification Audit
=============================================================
Paste into the NOC Dashboard's Automation Engine editor with ALL 15 devices
selected to validate OSPF, MPLS LDP, MP-BGP VPNv4, VRFs, Switches, and
end-to-end cross-zone data plane connectivity.
"""

import re

results = []


def record(name, passed, detail=""):
    results.append((name, passed, detail))
    log(f"[{'PASS' if passed else 'FAIL'}] {name} — {detail}", "success" if passed else "error")


log("========== 1. OSPF BACKBONE & PE ADJACENCIES ==========")
for dev_id, expected in [("core1", 3), ("core2", 3), ("core3", 3), ("pea1", 1), ("peb1", 1), ("pec1", 1)]:
    out = send_command(dev_id, "show ip ospf neighbor") or ""
    full_count = len(re.findall(r"\bFULL/", out))
    mgmt_leak = "192.168.133." in out
    ok = (full_count >= expected) and not mgmt_leak
    record(f"OSPF {dev_id.upper()}", ok, f"FULL={full_count}/{expected}, mgmt_leak={mgmt_leak}")

log("========== 2. MPLS LDP SESSIONS ==========")
for dev_id, expected in [("core1", 3), ("core2", 3), ("core3", 3), ("pea1", 1), ("peb1", 1), ("pec1", 1)]:
    out = send_command(dev_id, "show mpls ldp neighbor") or ""
    oper_count = len(re.findall(r"State:\s*Oper", out))
    record(f"LDP {dev_id.upper()}", oper_count >= expected, f"Oper sessions={oper_count}/{expected}")

log("========== 3. MP-BGP VPNv4 & VRF ROUTE IMPORT ==========")
for core in ["core1", "core2", "core3"]:
    out = send_command(core, "show ip bgp vpnv4 all summary") or ""
    peers_up = len(re.findall(r"^\d+\.\d+\.\d+\.\d+\s+4\s+65000\s+.*\s+\d+\s*$", out, re.MULTILINE))
    record(f"VPNv4 BGP {core.upper()}", peers_up >= 3, f"Established peers={peers_up}/3")

vrf_checks = [
    ("pea1", "ENTERPRISE-A", ["10.10.1.0", "10.20.1.0", "10.30.1.0"]),
    ("peb1", "ENTERPRISE-B", ["10.10.1.0", "10.20.1.0", "10.30.1.0"]),
    ("pec1", "ENTERPRISE-C", ["10.10.1.0", "10.20.1.0", "10.30.1.0"]),
]
for pe, vrf, nets in vrf_checks:
    out = send_command(pe, f"show ip route vrf {vrf}") or ""
    missing = [n for n in nets if n not in out]
    record(f"VRF {vrf} on {pe.upper()}", len(missing) == 0, "All 3 zone LANs present" if not missing else f"Missing: {missing}")

log("========== 4. FULL CROSS-ZONE DATA PLANE (CE & CUSTOMER ROUTERS) ==========")
ping_tests = [
    ("CE-A1 -> CE-B1", "cea1", "ping 10.20.1.1 source 10.10.1.1"),
    ("CE-A1 -> CE-C1", "cea1", "ping 10.30.1.1 source 10.10.1.1"),
    ("CE-B1 -> CE-C1", "ceb1", "ping 10.30.1.1 source 10.20.1.1"),
    ("R-A1 -> R-B1 (VLAN 10)", "ra1", "ping 10.20.1.2 source 10.10.1.2"),
    ("R-A1 -> R-C1 (VLAN 10)", "ra1", "ping 10.30.1.2 source 10.10.1.2"),
    ("R-B1 -> R-C1 (VLAN 10)", "rb1", "ping 10.30.1.2 source 10.20.1.2"),
    ("R-A1 -> R-B1 (172.16 LAN)", "ra1", "ping 172.16.2.1 source 172.16.1.1"),
]
for label, dev_id, cmd in ping_tests:
    out = send_command(dev_id, cmd) or ""
    m = re.search(r"Success rate is (\d+) percent", out)
    pct = int(m.group(1)) if m else 0
    record(f"Ping {label}", pct >= 80, f"{pct}% success")

log("========== 5. SWITCH & ACCESS LAYER CHECK ==========")
for sw in ["swa1", "swb1", "swc1"]:
    out = send_command(sw, "show vlan brief") or ""
    has_v10 = bool(re.search(r"^10\s+", out, re.MULTILINE))
    record(f"Switch {sw.upper()} VLAN 10", has_v10, "VLAN 10 active" if has_v10 else "VLAN 10 missing")

passed_n = sum(1 for _, ok, _ in results if ok)
log(f"\n========== SCORECARD: {passed_n}/{len(results)} PASSED ==========",
    "success" if passed_n == len(results) else "warning")