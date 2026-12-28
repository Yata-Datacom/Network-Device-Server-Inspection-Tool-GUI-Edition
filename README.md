<div align="center">

![CI](https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/ci.yml/badge.svg)

<img src="app_icon.ico" width="96" alt="Network Inspection Studio" />

# Network Inspection Studio

**SSH-based automated inspection tool for network devices and servers** — multi-vendor inspection, anomaly flagging, config backup, baseline diff, traffic test, security audit, active probes and **ring/health alerting** — as a desktop app on **Windows and Linux**, or as a headless **Linux service** (`netinspectd` daemon + `netinspect-cli` + web console).<br/>
<sub>[**English**](README.md) · [**简体中文**](README.zh-CN.md) · [**User guide**](docs/USER_GUIDE.md)</sub>

<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/ci?style=for-the-badge&label=CI&color=5E81AC&logo=githubactions&logoColor=white" alt="CI" /></a>
<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/build?style=for-the-badge&label=Build%20EXE&color=5E81AC&logo=githubactions&logoColor=white" alt="Build EXE" /></a>
<a href="https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases"><img src="https://img.shields.io/github/v/release/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition?style=for-the-badge&color=5E81AC&label=Download" alt="Download" /></a>
<a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-5E81AC?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" /></a>
<img src="https://img.shields.io/badge/platform-Windows%20%2F%20Linux-81A1C1?style=for-the-badge&logo=linux&logoColor=white" alt="Platform: Windows / Linux" />
<a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-8FBCBB?style=for-the-badge" alt="License: MIT" /></a>

</div>

> An SSH inspection studio for network operations and on-site engineers: one PC and one device list are enough to run multi-vendor inspection, config backup, traffic tests and ring alerting in one pass — on **Windows or Linux** desktop, or headless on a **Linux server as a service**.

<p align="center">
  <img src="assets/console-6.6-dashboard.jpg" width="960" alt="Network Inspection Console 6.6" />
</p>

---

## 🆕 What's new in 6.6.0

- **Production web console** — the single placeholder page is replaced by a full 10-workspace console (command deck, single / batch inspection, backup, test center, traffic test, security check, active probe, ring alerts, connection profiles) built from native ES modules under `netinspect_service/static/`; zero build chain, zero CDN and external fonts, works offline. Backend change is limited to mounting `/static` — no contract endpoint added or changed.
- **P1 complete** — `traffic_send` / `traffic_recv`, `security_check`, `probe` and `ring_online` all run on the existing `POST /api/tasks` + SSE progress/cancel (no new HTTP routes); `netinspect-cli known-hosts` adds known_hosts management and SSH strict host-key verification (on by default, `NETINSPECT_HOSTKEY_STRICT=0` to opt out).
- **Agent integration handoff** — `docs/HANDOFF_AGENT_INTEGRATION.md` lays out CLI self-description → MCP server → LLM endpoint (design only, no code yet).
- **Linux service mode `netinspectd`** — a daemon + `netinspect-cli` + web console + REST/SSE API for headless Linux hosts. Windows stays a single exe and does not load the service package.
- **Token auth on every `/api/*`** (including SSE and `/api/health`) — `hmac.compare_digest` compare, token from `NETINSPECT_TOKEN` > `--token` > auto-generated (printed once, or `--token-file` 0600). Non-loopback binds without a token refuse to start. Tokens never appear in logs, events, error messages or URLs (access-log `token=***`).
- **Report export API** — `POST /api/reports/export` (`html` / `csv` / `xlsx` for single & batch inspection, `csv` for connectivity) and `GET /api/reports/{name}` download; the engine's report generators are reused, never re-implemented.
- **Task kinds available now**: `connectivity`, `inspect_single`, `inspect_batch`, `backup`, `baseline`, `traffic_send`, `traffic_recv`, `security_check`, `probe`, `ring_online`.
- **Linux desktop support (6.4.0)** — gateway detection, ICMP, ARP/MAC lookup, file opening, CJK font fallback, and the credential vault upgraded from base64 to a **Fernet key file** (`~/.config/network_inspection_studio/vault.key`, 0600); `profiles.json` tightened to 0600.
- Also since 6.2: test center (connectivity + config baseline), credential vault, one-click inspection, report center, 10-workspace Studio shell, built-in inspection templates (6.3.0).
- Full history: [CHANGELOG](CHANGELOG.md).

---

## ⬇️ Download & Install

| Way | How |
|---|---|
| **Windows desktop exe** (recommended) | [Releases](https://github.com/Yata-Datacom/Network-Device-Server-Inspection-Tool-GUI-Edition/releases) — single-file exe, no install, no Python needed |
| Desktop from source (Windows / Linux) | `pip install -e ".[excel,yaml]"` → `net-inspect` (or `python net_inspect_v6.py`) |
| **Linux service mode** | `pip install -e ".[excel,yaml,service]"` → `netinspectd` / `netinspect-cli` (Debian/Ubuntu also `apt install python3-tk`; the engine imports tkinter, no X display needed for headless) |
| Legacy V5 GUI | `python v5/net_inspect_gui_v5.py` |

### 📖 Documentation

- [User guide (English)](docs/USER_GUIDE.md) · [使用指南（中文）](docs/USER_GUIDE.zh-CN.md)
- [CHANGELOG](CHANGELOG.md)
- [Linux service architecture](docs/LINUX_SERVICE.md) — `netinspectd` daemon, CLI, web console, API reference and verification status
- [Frontend/backend interface contract](docs/INTERFACE_CONTRACT.md) — source of truth for API / model / error semantics
- [Frontend & backend handoff](docs/HANDOFF_FRONTEND_BACKEND.md) — where the code lives, how to add a capability, known gaps
- [Agent integration handoff](docs/HANDOFF_AGENT_INTEGRATION.md) — spec for letting agents drive the tool via CLI / MCP / LLM endpoint

---

## 🚀 Quick Start

**Desktop:** put the device list next to the program — `devices.xlsx` (recommended, five columns) or `devices.txt` — and start. Double-click the exe, or `python net_inspect_v6.py` from source.

**Linux service mode (headless):**

```bash
python -m pip install -e ".[excel,yaml,service]"

# start on loopback; token auto-generated and printed once, or supply your own
export NETINSPECT_TOKEN='<your-token>'            # or --token ... / --token-file path (0600)
netinspectd --host 127.0.0.1 --port 8377
# → http://127.0.0.1:8377 (web console) · /docs (OpenAPI)

# drive it from the CLI
export NETINSPECT_TOKEN='<your-token>'
netinspect-cli status
netinspect-cli gateways
netinspect-cli templates --vendor huawei
netinspect-cli run connectivity --devices devices.txt --follow
netinspect-cli run batch --devices devices.txt --concurrency 5 --follow
netinspect-cli run single --host 192.0.2.1 --devtype huawei --user admin \
    --password-env DEV_PASS --commands "display version,display cpu-usage"
netinspect-cli run backup --devices devices.txt
netinspect-cli run baseline --devices devices.txt --save
netinspect-cli export --task t0001-ab12cd --format html
netinspect-cli export --task t0001-ab12cd --format csv --out ./report.csv
netinspect-cli --json run connectivity --devices devices.txt   # script-friendly
netinspect-cli --local run connectivity --devices devices.txt  # no daemon, no token
```

- Production unit example: [`packaging/netinspectd.service`](packaging/netinspectd.service)
- CLI exit codes: `0` success · `1` task failed/cancelled · `2` bad arguments
- `--local` runs in-process without a daemon; HTTP mode sends the token only in the `Authorization: Bearer` header

> **Privacy:** device lists, `profiles.json`, `baselines/`, `backups/`, `reports/` and exported HTML/CSV contain sensitive
> operational data. Never commit them to a public repository; the screenshots in this repository use synthetic data.

---

## ✨ Features

| | Feature |
| :-- | :-- |
| 🔎 | **Multi-vendor inspection** — Huawei / H3C / Cisco / Ruijie / Linux in one pass |
| 🔴 | **Anomaly flagging** — CPU / memory / disk / interface over threshold highlighted |
| 💾 | **Config backup** — batch backup of `running-config` / `current-configuration` |
| 🚦 | **Traffic test** — UDP / ICMP / TCP / TCP-SYN generators + built-in TCP receiver |
| 🛡️ | **Security audit** — read-only DHCP snooping / DAI / DNS / port isolation / port security checks |
| 📡 | **Active probes** — ICMP / DNS / DHCP / ARP / VLAN probes for on-site fault location |
| 🔁 | **Ring alert** — two-round sampling diff, raw evidence line, confidence and suggested action |
| 🚨 | **Fault view** — collapses scattered alerts into a few faults, each with clear actions |
| 📄 | **Report export** — HTML / CSV / XLSX, fault list on top and details below |
| 🧩 | **Built-in templates** — 6 scenario command packs + user `inspect_templates.json` |
| 🖥️ | **Linux service mode** — `netinspectd` daemon, CLI, web console, token auth, report API |

---

## 🖥️ Linux service mode (`netinspectd`)

| Capability | `kind` | Status |
|---|---|---|
| Connectivity test (ICMP / TCP 22 / SSH login) | `connectivity` | ✅ available |
| Single-host inspection | `inspect_single` | ✅ available |
| Batch inspection | `inspect_batch` | ✅ available |
| Config backup | `backup` | ✅ available |
| Configuration baseline diff | `baseline` | ✅ available |
| Report export (`html` / `csv` / `xlsx`) | — (`POST /api/reports/export`) | ✅ available |
| Traffic test (send / receive) | `traffic` | 🚧 planned |
| Security audit / active probes / ring sampling | — | 🚧 planned |

The service reuses the same V5 engine through a thin headless adapter (`netinspect_service/engine.py`) — SSH shell handling, paging-off, prompt detection, legacy-algorithm fallback and anomaly rules are shared, not duplicated. See [docs/LINUX_SERVICE.md](docs/LINUX_SERVICE.md) and [docs/INTERFACE_CONTRACT.md](docs/INTERFACE_CONTRACT.md).

---

## 🧰 Desktop Studio

| Area | What it does |
|---|---|
| **Workspaces** | 10 task workspaces instead of flat tabs; `Ctrl+1…9 / 0` switches pages |
| **Overview** | One-click inspection, recent reports (report center), health summary |
| **Single Host** | Inspect one device with an editable command set; built-in template dropdown |
| **Batch Inspection** | Parallel multi-device inspection (concurrency 1–10), live status, anomaly stats, HTML/CSV export |
| **Config Backup** | Backs up to `backups/<type>/<IP>/<IP>_<time>.cfg`; Linux devices excluded |
| **Test Center** | Connectivity test + configuration baseline diff |
| **Profiles** | Saved connections; passwords encrypted in the credential vault (DPAPI on Windows, Fernet key file on Linux) |
| **Traffic Test** | UDP / ICMP / TCP / TCP-SYN generators + built-in receiver. ⚠ `rate=0` sends unfiltered (about 97k pps single-threaded) — never use 0 on localhost |
| **Security Test** | Read-only DHCP snooping / DAI / DNS / port isolation / port security checks |
| **Active Test** | ICMP / DNS / DHCP / ARP / VLAN probes |
| **Ring Alert** | Loop / hardware-health alerting (see below) |

**Built-in templates (6.3.0)**: hardware health (optical DOM / power / fans / temperature), link & topology (STP / LLDP-CDP / MAC-ARP / port-channel / errors), routing (route table / OSPF / BGP / VRRP-HSRP), security baseline (SSH / users / ACL / SNMP / HTTP / login failures), DHCP services, and a Linux deep-inspection pack. Add your own via `inspect_templates.json` next to the exe/source (same-name entries override built-ins).

---

## 🔁 Ring alert & fault view

Ring Alert results **show the "fault view" by default**: no longer hundreds of scattered alerts, but **a few faults**, each answering what is seen / the diagnosis / what to do, with a confidence level and "handle this one first" ranking. Switch to **Alert details** for the per-item evidence.

| ID | Check | Basis | Source |
|---|---|---|---|
| D1 | MAC flapping | Same MAC+VLAN moved port between rounds | `display mac-address` |
| D2 | STP topology change | Topology-change delta per minute over threshold | `display stp` |
| D3 | Root bridge change | Root bridge ID / root port changed | `display stp` |
| D4 | Broadcast/multicast storm | Broadcast+multicast packet rate over threshold | `display interface` |
| D5 | Interface errors growing | CRC / input-error delta per minute over threshold | `display interface [brief]` |
| D6 | Link flapping | up/down count per hour over threshold | `display interface` |
| D7 | Vendor log keywords | Log event-name mapping | `display logbuffer` / `display alarm active` |
| D10 | Optical degradation | Rx power too low / >3 dB drop between rounds / module alarm | `display interface` |
| D11 | Temperature | Over threshold or rising fast | `display temperature` |
| D12 | Power / component | Any component not `Normal`; healthy count dropping | `display device` |
| D13 | Same-device MAC multi-port | Same MAC+VLAN on ≥2 non-aggregated ports | `display mac-address` |
| D8 * | BPDU anomaly | Abnormal BPDU rate; own Bridge ID received = self-loop | `display stp interface` |
| D9 * | Cross-device correlation | Same MAC on two devices at once; TC jumping together | multi-device comparison |

\* deep checks, off by default. Two-round sampling (default interval 30 min) is required for all delta checks — a single snapshot cannot show "still growing"; single-round mode covers keyword and absolute-value checks only.

**Rules live in one file**: `rules.yaml` next to the program (auto-created) — thresholds + regex log keywords; edit and click **Reload rules**, no repackaging. Use full event names (e.g. `MSTP/4/PORT_STATE_DISCARDING`), not bare words.

**Known limitations**: single round cannot show growth; unsupported commands are recorded as capability notes without false alerts; Huawei parsers are fully implemented, other vendors extend once real output is available; optical power trusts the device-reported threshold when the module is unknown.

---

## 📑 Device list format

**`devices.txt`**
```
# Format: IP:user:password:[type]:"command1,command2,..."
# type is optional (linux/cisco/huawei/h3c/ruijie), default cisco; # comment lines are supported
192.0.2.1:admin:yourpass:cisco:"show version,show ip int brief"
192.0.2.2:root:yourpass:linux:"hostnamectl --static,uname -r"
192.0.2.3:admin:yourpass:huawei:"display version,display ip int brief"
```

**`devices.xlsx`** (recommended) — five columns, row 1 is the header: `IP | Username | Password | Type | Commands (comma or newline separated)`. When both files exist, **xlsx is read first**.

---

## 📏 Anomaly detection thresholds

| Device type | Metric | Threshold | Source |
|---|---|---|---|
| Linux | CPU Load (5min) | > 4.0 | `uptime` |
| Linux | Disk usage | > 80% | `uptime`, `df -h` |
| Cisco | CPU 5sec Utilization | > 80% | `show processes cpu sorted` |
| Huawei | CPU Usage | > 80% | `display cpu-usage` |
| Huawei | Memory Usage | > 80% | `display memory-usage` |

Edit the `ANOMALY_RULES` table in `v5/net_inspect_gui_v5.py`; ring thresholds stay in `rules.yaml`.

---

## ❓ FAQ

**Q: Old devices will not connect (`no acceptable host key` / algorithm mismatch)?**
Old models only offer the `ssh-rsa` host key and sha1 kex. The tool puts these algorithms back into the preference list at startup; **you must pin `paramiko>=3.5,<4`** — paramiko 4/5 removed the `ssh-rsa` implementation entirely.

**Q: Network device output is truncated / paged?**
The tool automatically sends the paging-off command: Cisco/Ruijie `terminal length 0`, Huawei/H3C `screen-length 0 temporary`.

**Q: Where did the reports / configurations go?**
Next to the program (exe): `profiles.json` / `presets.json` / `backups/` / `reports/` (fixed the early `%TEMP%\_MEIxxxx` issue). In service mode the data directories follow the daemon working directory — see [docs/LINUX_SERVICE.md](docs/LINUX_SERVICE.md) §5.3.

**Q: Can the web console be exposed beyond localhost?**
Yes, but `--host 0.0.0.0` (any non-loopback bind) **requires** a token or the daemon refuses to start. Put TLS in front of it if it crosses an untrusted network.

**Q: How do I rebuild the exe / run the tests?**
See [Development & Tests](#-development--tests).

---

## 📁 Project layout

```
network_A/
├── net_inspect_v6.py            # Studio desktop app (V6, Tkinter)
├── netinspect_service/          # Linux service mode
│   ├── api.py                   # FastAPI app: REST + SSE, token auth (netinspectd)
│   ├── tasks.py                 # task manager: run / cancel / progress events
│   ├── engine.py                # headless adapter over the V5 engine
│   ├── cli.py                   # netinspect-cli (HTTP client or --local)
│   └── static/index.html        # placeholder web console
├── netinspect_secrets.py        # credential vault (DPAPI / Fernet)
├── netinspect_tests.py          # connectivity test + config baseline logic
├── ring_panel.py                # ring alert tab (UI + sampling + offline analysis)
├── ring_analyze.py              # orchestration: parse → checks → aggregate/export
├── ring_rules.py                # check engine (pure functions)
├── ring_parsers.py              # vendor output parsers
├── v5/                          # V5 engine + legacy GUI (self-contained, reused by the service)
├── rules.yaml                   # ring thresholds + log keywords
├── tests/                       # pytest suite (service, ring engine, platform compat, ...)
├── tools/                       # dev helpers (e.g. ring_ui_smoke.py)
├── v4/, 巡检工具迭代/            # older snapshots, kept for reference only
├── docs/                        # user guide, interface contract, Linux service, handoff
├── packaging/netinspectd.service
├── examples/linux_inspect_cli.py
├── assets/                      # screenshots
├── NetworkInspectionV6.spec     # PyInstaller spec (Studio, onefile)
├── NetworkInspectionV6-onedir.spec  # PyInstaller spec (Studio, onedir — 推荐发布形态)
├── NetworkInspectionConsole.spec    # PyInstaller spec (Web 控制台服务, onedir)
├── netinspect_console.py            # Web 控制台桌面启动器（起 127.0.0.1:8377 + 开浏览器）
└── pyproject.toml
```

---

## 🛠️ Development & Tests

```bash
# install with dev + service dependencies (pytest / ruff / openpyxl / PyYAML / fastapi / uvicorn / httpx)
python -m pip install -e ".[dev,service]"

# run the tests
python -m pytest -q

# static checks (E9/F/B gate)
ruff check .

# build the app folder (Windows, recommended: onedir -> dist/Network Inspection Studio 6.6/)
python -m PyInstaller --clean --noconfirm NetworkInspectionV6-onedir.spec
# build the Web console package (Windows, onedir -> dist/Network Inspection Console 6.6/)
python -m PyInstaller --clean --noconfirm NetworkInspectionConsole.spec
# onefile single exe (may fail to start on machines where the bootloader cannot create %TEMP%\_MEIxxxx)
python -m PyInstaller --clean --noconfirm NetworkInspectionV6.spec
cd v5 && python -m PyInstaller --clean --noconfirm NetworkInspectionV5.spec   # legacy V5
```

**Web 控制台包**（`dist/Network Inspection Console 6.6/`）：双击 `Network Inspection Console 6.6.exe`，
它会在 `127.0.0.1:8377` 起 netinspectd、写 `token.txt` 并自动打开浏览器到 `/ ?token=...`；
`reports/ backups/ baselines/ data/` 都落在 exe 同目录。关闭控制台窗口即停止服务。
```bash
```

- CI: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — pytest on Windows and on Linux (xvfb, python3-tk), ruff `E9/F/B` gate; [`.github/workflows/build.yml`](.github/workflows/build.yml) — tag or manual → V6 + V5 exe artifacts
- The version number lives in **three places** (`pyproject.toml`, `net_inspect_v6.py::__version__`, `netinspect_service/__init__.py::__version__`) and they must stay in sync
- `tests/test_service.py` covers the task manager lifecycle, the three runners (FakeEngine, no real network), profiles never written in plain text, CLI parsing, and API smoke tests (auto-skipped when fastapi is absent)

---

## 📄 License & Disclaimer

Personal/educational tool. Use it only on devices you are authorized to access — all inspection commands are read-only queries, but **do confirm authorization before running**. License: **MIT** ([LICENSE](LICENSE)).

**Third-party:** `paramiko` / `openpyxl` / `PyYAML` / `cryptography` (non-Windows) / optional `fastapi` + `uvicorn`; their copyright and licences belong to their respective authors. Every command sent to a device is a read-only query — the tool pushes no configuration.

---

<div align="center">
<sub>MIT License · © 2026 Yata-Datacom · Network Inspection Studio</sub>
</div>
