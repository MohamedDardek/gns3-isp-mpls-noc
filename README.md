# ISP 3-Zone MPLS L3VPN Lab & Real-Time NOC Command Center

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-WebSockets-000000?style=flat&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Cisco](https://img.shields.io/badge/Cisco-IOS_%2F_IOS--XE-1BA0D7?style=flat&logo=cisco&logoColor=white)](https://www.cisco.com/)
[![MPLS](https://img.shields.io/badge/MPLS-L3VPN_%7C_VPNv4_%7C_LDP-0EA5E9?style=flat)](#)
[![GNS3](https://img.shields.io/badge/GNS3-15_Nodes-2C3E50?style=flat)](#)

A carrier-grade **15-device GNS3 ISP MPLS L3VPN emulation** spanning a redundant **AS 65000** provider core and three multi-tenant customer zones (**Zones A, B, and C**), managed by a custom **Flask + WebSocket Network Operations Center (NOC)** dashboard with SSH jump-host tunneling, throttled telemetry polling, configuration versioning/diffs, and a browser-based Python/Netmiko automation engine.

![NOC Command Center Overview](docs/screenshots/Overview.png)

---

## Dashboard Showcase

| Interactive 15-Node MPLS Topology | Managed Device Inventory |
| :---: | :---: |
| ![MPLS Topology](docs/screenshots/MPLS%20Topology.png) | ![Managed Devices](docs/screenshots/Devices.png) |
| **Configuration Archive & Diff Viewer** | **Python / Netmiko Automation Engine** |
| ![Config and Diff Viewer](docs/screenshots/Config%20%26%20Diff.png) | ![Automation Engine](docs/screenshots/Automation.png) |
| **Debounced Alert Center** | **GNS3 REST API & Jump-Host Diagnostics** |
| ![Alert Center](docs/screenshots/Alerts.png) | ![System and GNS3 Integration](docs/screenshots/System%20%26%20GNS3.png) |

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph BACKBONE["AS 65000 Provider Backbone · OSPF Area 0 · MPLS LDP · MP-BGP VPNv4"]
        C1["CORE-1 (CSR1000V)<br/>Lo0: 1.1.1.1 · RR"]
        C2["CORE-2 (CSR1000V)<br/>Lo0: 2.2.2.2 · RR"]
        C3["CORE-3 (CSR1000V)<br/>Lo0: 3.3.3.3 · RR"]
        C1 -- "10.0.12.0/30" --- C2
        C1 -- "10.0.13.0/30" --- C3
        C2 -- "10.0.23.0/30" --- C3
    end

    subgraph ZA["Zone A · VRF ENTERPRISE-A (RT 65000:100)"]
        PEA["PE-A1 (c7200)<br/>Lo0: 10.1.1.1"]
        CEA["CE-A1 (c3745)<br/>AS 65001"]
        SWA["SW-A1 (IOSv-L2)<br/>VLAN 10"]
        RA["R-A1 (c3725)<br/>172.16.1.0/24"]
        PEA -- "192.168.1.0/30 eBGP" --- CEA --- SWA --- RA
    end

    subgraph ZB["Zone B · VRF ENTERPRISE-B (RT 65000:200)"]
        PEB["PE-B1 (c7200)<br/>Lo0: 10.1.1.2"]
        CEB["CE-B1 (c3745)<br/>AS 65002"]
        SWB["SW-B1 (IOSv-L2)<br/>VLAN 10"]
        RB["R-B1 (c3725)<br/>172.16.2.0/24"]
        PEB -- "192.168.2.0/30 eBGP" --- CEB --- SWB --- RB
    end

    subgraph ZC["Zone C · VRF ENTERPRISE-C (RT 65000:300)"]
        PEC["PE-C1 (c7200)<br/>Lo0: 10.1.1.3"]
        CEC["CE-C1 (c3745)<br/>AS 65003"]
        SWC["SW-C1 (IOSv-L2)<br/>VLAN 10"]
        RC["R-C1 (c3725)<br/>172.16.3.0/24"]
        PEC -- "192.168.3.0/30 eBGP" --- CEC --- SWC --- RC
    end

    C1 -- "10.0.1.0/30" --- PEA
    C2 -- "10.0.2.0/30" --- PEB
    C3 -- "10.0.3.0/30" --- PEC
```

### Key Engineering Features
- **Control & Data Plane:** Single-area **OSPF Area 0** (`point-to-point` backbone links + `passive-interface GigabitEthernet4`), **MPLS LDP** label distribution with Penultimate Hop Popping (PHP), **MP-BGP VPNv4** route reflection across three CSR1000V cores, and **eBGP PE–CE** peering inside isolated customer VRFs.
- **SSH Jump-Host Tunneling:** Tunnels all 15 management sessions (`192.168.133.0/24`) via Paramiko `direct-tcpip` channels through the GNS3 VM (`192.168.133.129`), eliminating Windows VMnet1 host-only ARP limitations.
- **Throttled Poller & Debounced Alerts:** Caps polling at 4 concurrent SSH threads (`ThreadPoolExecutor`) with automatic retries to prevent OpenSSH `MaxSessions` exhaustion, debounces `device_down` alerts across 2 consecutive failures, and auto-resolves incidents on recovery.
- **NOC Command Center UI:** Obsidian dark/light theme, live 15-node interactive MPLS SVG topology, per-node CPU & IOS/IOS-XE processor memory telemetry, SQLite metric history charts, running-config version archive with unified diff viewer, GNS3 REST API start/stop/reload controls, and a Monaco-powered Python automation engine with real-time WebSocket console streaming.

---

## Device Inventory

| ID | Hostname | Mgmt IP | Role | Platform | Loopback0 / LAN |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `core1`–`core3` | `CORE-1`..`3` | `192.168.133.11`–`.13` | Core P / VPNv4 RR (AS 65000) | CSR1000V (`cisco_xe`) | `1.1.1.1`–`3.3.3.3/32` |
| `pea1`–`pec1` | `PE-A1`..`C1` | `192.168.133.21`–`.23` | Provider Edge (VRFs A/B/C) | c7200 (`cisco_ios`) | `10.1.1.1`–`.3/32` |
| `cea1`–`cec1` | `CE-A1`..`C1` | `192.168.133.31`–`.33` | Customer Edge (AS 65001–65003) | c3745 (`cisco_ios`) | `10.10/20/30.1.0/24` |
| `swa1`–`swc1` | `SW-A1`..`C1` | `192.168.133.41`–`.43` | Access Switch (VLAN 10) | IOSv-L2 (`cisco_ios`) | `10.x0.1.10/24` |
| `ra1`–`rc1` | `R-A1`..`C1` | `192.168.133.51`–`.53` | Customer Router | c3725 (`cisco_ios`) | `172.16.1`–`3.0/24` |

---

## Live Verification & MPLS Failover Proof

Tested via the NOC Automation Engine by shutting down the primary backbone link (`CORE-1 GigabitEthernet1`, `10.0.12.0/30`) and tracing `CE-A1 (10.10.1.1)` to `CE-B1 (10.20.1.1)`:

| Metric | Primary Link Down (`CORE-1 Gi1` Shutdown) | Primary Link Restored (`Gi1` Up) |
| :--- | :--- | :--- |
| **Path** | `PE-A1 → CORE-1 → CORE-3 → CORE-2 → PE-B1 → CE-B1` | `PE-A1 → CORE-1 → CORE-2 → PE-B1 → CE-B1` |
| **Hop Count** | 6 hops | 5 hops |
| **Core Transit IP** | `10.0.13.2` → `10.0.23.1` | `10.0.12.2` (direct) |
| **Avg Latency** | `52 ms` (44/52/60 ms) | `33 ms` (28/33/40 ms) |
| **Packet Loss** | `0%` (5/5 ICMP echo replies) | `0%` (5/5 ICMP echo replies) |

```text
# Failover Traceroute (CORE-1 Gi1 shutdown — rerouted automatically via CORE-3)
1 192.168.1.1   12 msec 16 msec 16 msec
2 10.0.1.1      [MPLS: Labels 22/16 Exp 0] 36 msec 40 msec 56 msec
3 10.0.13.2     [MPLS: Labels 17/16 Exp 0] 64 msec 68 msec 32 msec
4 10.0.23.1     [MPLS: Labels 22/16 Exp 0] 44 msec 40 msec 28 msec
5 192.168.2.1   [AS 65000] [MPLS: Label 16 Exp 0] 32 msec 32 msec 28 msec
6 192.168.2.2   [AS 65000] 32 msec 32 msec 32 msec
```

---

## Engineering Challenges Solved

- **Management-Plane OSPF Hijack:** `network 0.0.0.0 255.255.255.255 area 0` initially formed OSPF adjacencies over `GigabitEthernet4` (`192.168.133.0/24`), poisoning LDP/VPNv4 next-hops. Fixed with `passive-interface GigabitEthernet4` on all cores.
- **Dynamips OSPF DR/BDR Deadlock:** Mixed CSR1000V (`Gi`) ↔ c7200 (`Fa`) links stalled in `INIT/2WAY` under default broadcast mode. Fixed with explicit `ip ospf network point-to-point` on both ends of all backbone links.
- **c7200 SSH Channel Drops During LDP Resets:** Heavy MPLS/VRF pushes caused Dynamips c7200s to pause for 90–120 s and close the SSH socket before Netmiko exited config mode. Resolved with `cmd_verify=False`, `exit_config_mode=False`, 300 s timeouts, and a 30 s reconnect fallback using `send_command_timing("write memory")`.
- **False-Positive `device_down` Alerts:** Uncapped 15-thread polling saturated OpenSSH's default `MaxSessions 10` on the jump host. Fixed with a 4-worker `ThreadPoolExecutor`, 2x retries, 2-strike alert debouncing, and automatic recovery resolution.

---

## Quick Start

### Prerequisites
- GNS3 + GNS3 VM (`192.168.133.129` on VMnet1)
- Python 3.10+ on the host machine
- Cisco images (`CSR1000V`, `c7200`, `c3745`, `IOSv-L2`, `c3725`) — *excluded from this repository for licensing reasons*

### Setup & Launch
1. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
2. **Configure environment (optional — overrides default lab credentials):**
   ```powershell
   Copy-Item .env.example .env
   ```
3. **Start the GNS3 lab** (`topology/isp-3zone.gns3`) and power on all 15 nodes.
4. **Launch the NOC dashboard:**
   ```powershell
   python gns3_monitor_isp.py
   ```
5. Open **`http://localhost:8080`**, go to **System & GNS3 → Re-discover Nodes**, and run `scripts/isp_config_ospf_fixed.py` or `scripts/audit_mpls_lab.py` from the **Automation** tab.

---

## Security Notice

This tool is built for **isolated local lab environments**. The Flask server binds to `0.0.0.0:8080` without web authentication, uses Paramiko `AutoAddPolicy`, and executes user-submitted Python scripts locally. Do not expose it to untrusted networks.

---

## Author

**Mohamed Dardek** — 5th-Year Network Engineering Student  
[GitHub](https://github.com/MohamedDardek)