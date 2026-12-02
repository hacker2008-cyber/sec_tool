# SecTool — Cyberpunk SIEM & IPS Dashboard

SecTool is a Windows-focused C11 network-monitoring and security project. It combines packet capture, traffic statistics, threat-event display, and an IDS/IPS-style dashboard built with Raylib.

> **Project status:** The application currently builds with MinGW-w64 GCC and `mingw32-make` using the bundled Raylib and Npcap SDK folders described below. A successful build confirms compilation and linking; it does not, by itself, prove that every detection or prevention feature works correctly. Validate packet capture and blocking behavior in an authorized test environment before relying on them.

![Language](https://img.shields.io/badge/Language-C11-00599C?style=flat-square&logo=c)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20MinGW--w64-blue?style=flat-square)
![UI](https://img.shields.io/badge/UI-Raylib-FFB300?style=flat-square)
![Database](https://img.shields.io/badge/Database-SQLite3-003B57?style=flat-square&logo=sqlite)
![License](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)

---

## Features

- **Packet capture:** Uses Npcap to capture network traffic from a selected/available Windows network interface.
- **Traffic dashboard:** Displays packet totals, throughput, protocol distribution, and recent traffic activity.
- **Threat-event console:** Displays detected events with severity, rule name, source IP, and a description.
- **IDS/IPS modes:** Provides passive monitoring and an active-response mode. Test the actual response behavior before treating an alert as proof that traffic was blocked.
- **Port-scan detection:** Includes stateful source-IP/port tracking intended to identify horizontal port scans.
- **Forensic storage:** Uses the bundled SQLite source for local event/packet-related records.
- **Multithreaded design:** Separates capture, SIEM processing, and GUI work using the project's threading and ring-buffer components.
- **Raylib interface:** Provides the dark cyberpunk-style desktop dashboard.

## Requirements

### Build-time requirements

Install these tools on Windows 10 or Windows 11 (64-bit):

1. **MinGW-w64 GCC** — a 64-bit GCC toolchain.
2. **GNU Make** — available as `mingw32-make` in the examples below.
3. **Npcap SDK** — its headers and link libraries are needed to compile and link SecTool.
4. **Raylib development files** — headers and a library compatible with your MinGW-w64 toolchain.

SQLite is compiled from the source included in this repository, so a separate SQLite development package should not be required.

### Runtime requirements

- **Npcap driver/runtime** must be installed on the Windows machine for live packet capture.
- Run SecTool from an elevated PowerShell window when the operations being tested require administrator permissions (for example, packet capture or Windows Firewall rule management).
- If using a dynamically linked Raylib build, its required DLL must also be available at runtime. The recommended project layout below uses a MinGW-compatible static library where possible.

> Npcap's SDK and Npcap's runtime/driver are different. Bundling the SDK does not install the Npcap driver on another user's computer.

## Repository setup

Clone the repository:

```powershell
git clone https://github.com/hacker2008-cyber/sec_tool.git
cd sec_tool
```

The project expects the third-party dependencies in the following layout:

```text
sec_tool/
├── include/
├── src/
│   ├── main.c
│   ├── pal.c
│   ├── ring_buffer.c
│   ├── ips_engine.c
│   ├── ips_response.c
│   ├── siem_engine.c
│   ├── gui_dashboard.c
│   └── sqlite3.c
├── third_party/
│   ├── npcap/
│   │   ├── Include/
│   │   │   ├── pcap.h
│   │   │   └── pcap/
│   │   └── Lib/
│   │       └── x64/
│   │           ├── wpcap import library
│   │           └── Packet import library
│   └── raylib/
│       ├── include/
│       │   └── raylib.h
│       └── lib/
│           └── libraylib.a
├── makefile
└── README.md
```

The exact filenames and formats of the Npcap libraries can vary by SDK/toolchain. The libraries in `third_party/npcap/Lib/x64` must be link-compatible with the installed MinGW-w64 GCC. A Visual Studio `.lib` file is not necessarily directly usable by MinGW GCC; if linking fails, use compatible MinGW import libraries.

Keep the Npcap SDK and Raylib license notices with the third-party files when redistributing the repository. Check their respective license terms before redistributing dependency binaries.

## Build

Open PowerShell in the project root. Confirm the compiler and make are available:

```powershell
gcc --version
mingw32-make --version
```

Check that the dependency files exist:

```powershell
Test-Path "third_party\npcap\Include\pcap.h"
Test-Path "third_party\raylib\include\raylib.h"
Get-ChildItem "third_party\npcap\Lib\x64"
Get-ChildItem "third_party\raylib\lib"
```

Both `Test-Path` commands should return `True`.

Clean previous object files and build:

```powershell
mingw32-make clean
mingw32-make
```

If the build succeeds, the executable is created in the project root:

```text
sec_tool.exe
```

### Common build problems

| Error | Likely cause | What to check |
|---|---|---|
| `pcap.h: No such file or directory` | Npcap SDK include directory is missing or incorrectly placed | Confirm `third_party/npcap/Include/pcap.h` exists and the Makefile includes that directory |
| `cannot find -lwpcap` or `cannot find -lPacket` | Npcap libraries are missing or not in the expected format/location | Check `third_party/npcap/Lib/x64` and MinGW compatibility |
| `cannot find -lraylib` | Raylib library is missing or named/located differently | Check `third_party/raylib/lib` for `libraylib.a` or a compatible import library |
| Missing DLL when launching | A dynamically linked dependency is unavailable | Install/provide the required runtime DLL or use a compatible static build |
| Packet capture does not start | Npcap runtime, permissions, or interface selection issue | Confirm Npcap is installed, run elevated if required, and check the capture interface |

## Run

Open PowerShell as Administrator if you are testing packet capture or firewall response functionality, then run:

```powershell
.\sec_tool.exe
```

Use only a network interface and test traffic that you own or are authorized to monitor.

## Testing and verification

### 1. Passive monitoring (IDS)

1. Start SecTool.
2. Select or configure the network interface if the application exposes that option.
3. Generate ordinary traffic, such as loading a website.
4. Check whether packet totals, throughput, and protocol counts change.

A changing dashboard is useful evidence, but verify that the values come from captured packets rather than simulated or placeholder data.

### 2. Port-scan detection

On a separate machine you own or are authorized to test, scan the SecTool host:

```powershell
nmap -sS -p 1-100 <YOUR_HOST_IP>
```

Check whether the threat console reports a port-scan event and whether the source IP and event details are correct. Do not scan networks without permission.

### 3. Active response (IPS)

1. First confirm passive monitoring works.
2. Enable active mode using the dashboard control.
3. Repeat a controlled test against a machine you own or are authorized to test.
4. Verify the Windows Firewall rule was created and that the intended traffic is actually blocked.
5. Disable active mode and verify that passive monitoring no longer performs blocking actions.

**Important:** An alert message saying that a block rule was applied is not sufficient proof that packets were dropped. Confirm the firewall rule and test connectivity independently. The displayed blocked-packet counter should only increase when the application has reliable evidence that a blocking action succeeded.

## Project structure

```text
sec_tool/
├── include/
│   ├── common.h
│   ├── gui_dashboard.h
│   ├── ips_engine.h
│   ├── ips_response.h
│   ├── pal.h
│   ├── ring_buffer.h
│   ├── siem_engine.h
│   └── sqlite3.h
├── src/
│   ├── main.c
│   ├── pal.c
│   ├── ring_buffer.c
│   ├── ips_engine.c
│   ├── ips_response.c
│   ├── siem_engine.c
│   ├── gui_dashboard.c
│   └── sqlite3.c
├── third_party/
│   ├── npcap/
│   └── raylib/
├── makefile
└── README.md
```

## License

This project is licensed under the MIT License. See the `LICENSE` file if included in the repository. Third-party dependencies remain subject to their own license terms.
