# sec_tool
SecTool is a multi-threaded C11 SIEM, IDS, and Active IPS platform. Features raw packet inspection, stateful port scan correlation, embedded SQLite forensics, and real-time Windows Firewall kernel drops—all wrapped in a 60 FPS Cyberpunk GUI.
# SecTool // Cyberpunk SIEM & Active IPS Console

![Language](https://img.shields.io/badge/Language-C11-00599C?style=flat-square&logo=c)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20MinGW64-blue?style=flat-square)
![UI Engine](https://img.shields.io/badge/UI-Raylib%20%2860%20FPS%29-FFB300?style=flat-square)
![Database](https://img.shields.io/badge/Database-SQLite3-003B57?style=flat-square&logo=sqlite)
![License](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)

**SecTool** is a lightweight, high-performance security platform written in C11 that combines live network telemetry, behavioral threat correlation, and active kernel-level intrusion prevention into a hardware-accelerated Cyberpunk SOC console.

---

## ⚡ Features & Capabilities

* **📡 Raw Packet Ingestion (IDS):** Captures live IPv4 packets directly from local network interface cards (NICs) using standard `Npcap` / `libpcap` drivers.
* **🛡️ Active Threat Response (IPS):** Features real-time switching between **Passive IDS Mode** and **Active IPS Mode**. Automatically generates Windows Firewall kernel drop rules (`netsh`) and injects raw TCP Reset (`RST`) frames to kill malicious connections.
* **🧠 Stateful Behavioral Heuristics:** Tracks source IP access patterns using rolling time-window trackers (`ScanTracker`) to flag horizontal port scan attempts ($\ge 8$ probed ports).
* **📊 Visual Cyberpunk SOC Console:** 60 FPS Raylib dashboard featuring live throughput graphs ($KB/s$), protocol breakdown donut charts (TCP, UDP, ICMP), threat severity logging, and real-time IP filtering.
* **💾 Forensic Logging:** Embedded SQLite3 database engine (`sec_tool.db`) for offline incident analysis and raw packet auditing.
* **⚡ Multi-Threaded Architecture:** Clean separation of Packet Capture, SIEM Engine, and Raylib GUI using custom mutex-protected Ring Buffers (`RingBuffer`) and a Platform Abstraction Layer (`pal.h`).

---

## 🏗️ System Architecture

```text
                  [ Network Interface Card (NIC) ]
                               │
                               ▼
     ┌──────────────────────────────────────────────────┐
     │   IPS Engine Thread (src/ips_engine.c)           │
     │   - Raw Npcap Packet Capture                      │
     │   - Protocol & Header Decoding                   │
     └─────────────────────────┬────────────────────────┘
                               │ (PacketEvent via RingBuffer)
                               ▼
     ┌──────────────────────────────────────────────────┐
     │   SIEM Correlation Engine (src/siem_engine.c)    │
     │   - Stateful Scan Tracker (Horizontal Scans)     │
     │   - SQLite Persistent Logging (sec_tool.db)      │
     │   - Active Defense Trigger (src/ips_response.c) │
     └─────────────────────────┬────────────────────────┘
                               │ (AlertEvent via RingBuffer)
                               ▼
     ┌──────────────────────────────────────────────────┐
     │   GUI Dashboard (src/gui_dashboard.c)            │
     │   - Hardware Accelerated Cyberpunk UI (Raylib)   │
     │   - Real-Time Bandwidth & Donut Visualizations   │
     └─────────────────────────┬────────────────────────┘
                               │
                               ▼
            [ Real-Time 60 FPS Cyberpunk GUI Console ]
```
# 📋 Prerequisites
Before building sec_tool, ensure your development environment has the following installed:

Windows 10 / 11 (64-bit)

MSYS2 Environment: Download MSYS2

Npcap Driver & SDK: Download Npcap (Ensure "Install Npcap in WinPcap API-compatible Mode" is checked)
📥 Step 1: Install Dependencies via MSYS2
Open MSYS2 UCRT64 Terminal and install the required C toolchain, Raylib, and WinPcap libraries:

```
pacman -Syu
pacman -S mingw-w64-ucrt-x86_64-gcc \
          mingw-w64-ucrt-x86_64-make \
          mingw-w64-ucrt-x86_64-raylib \
          mingw-w64-ucrt-x86_64-winpcap
```
🚚 Step 2: Download & Clone the Repository
Open PowerShell or your terminal, navigate to your work directory, and clone the repository:

```
git clone [https://github.com/YOUR_USERNAME/sec_tool.git](https://github.com/hacker2008-cyber/sec_tool.git)
cd sec_tool
```
🛠️ Step 3: Compile the Project
Add the MSYS2 compiler toolchain to your PowerShell session path:

```
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
```
Clean any previous build artifacts and run mingw32-make:

```
mingw32-make clean
mingw32-make
```
Upon success, sec_tool.exe will be generated in the root directory.

🚀 Step 4: Run the Application
⚠️ Important: You MUST launch PowerShell as Administrator so the engine can capture raw network interface frames and insert kernel firewall rules via netsh.

Open PowerShell as Administrator.

Navigate to your project directory and execute:

```
.\sec_tool.exe
```
🧪 How to Test & Verify Features
1. Passive Monitoring (IDS Mode)
Launch sec_tool.exe. By default, it operates in MODE: IDS (PASSIVE).

Browse websites or open network apps. Watch the Throughput, Total Packets, and Protocol Distribution donut chart update live.

2. Simulating a Port Scan Attack
Run a local port scan from another machine or local network device against your host IP:

```text
nmap -sS -p 1-100 <YOUR_HOST_IP>
```
Observe the Real-Time Threat Correlation Console. A PORT_SCAN_DETECTED alert flagged with HIGH severity will trigger automatically.

3. Active Prevention (IPS Mode)
Click the upper-right mode button to toggle to MODE: IPS (ACTIVE DROP).

When a port scan or blocked IP is detected, sec_tool will issue an immediate Windows Firewall rule (netsh advfirewall firewall add rule...) to drop incoming traffic from that source IP at the kernel layer.

# 📁 Repository Structure
```text
sec_tool/
├── include/
│   ├── common.h          # Global types, PacketEvent & AlertEvent contracts
│   ├── gui_dashboard.h   # Raylib rendering configuration & state
│   ├── ips_engine.h      # Npcap raw packet capture thread definitions
│   ├── ips_response.h    # Active response & Windows Firewall interfaces
│   ├── pal.h             # Platform Abstraction Layer (Threading/Mutexes)
│   ├── ring_buffer.h     # Lockless/mutex-backed thread ring buffer
│   ├── siem_engine.h     # Threat correlation engine & SQLite structures
│   └── sqlite3.h         # SQLite embedded database headers
├── src/
│   ├── gui_dashboard.c   # Hardware-accelerated Raylib UI rendering
│   ├── ips_engine.c      # Network card listener loop & packet decoder
│   ├── ips_response.c    # Active TCP RST generator & Firewall manager
│   ├── main.c            # Engine initialization & thread orchestrator
│   ├── pal.c             # Cross-platform thread & timing primitives
│   ├── ring_buffer.c     # Thread-safe ring buffer implementation
│   ├── siem_engine.c     # Stateful scan detection & SQLite persistence
│   └── sqlite3.c         # Embedded SQLite amalgamation source
├── .gitignore            # Git exclusion rules
├── Makefile              # MinGW32 build automation file
└── README.md             # Project documentation
```
# 📄 License
This project is open-source software licensed under the MIT License.
