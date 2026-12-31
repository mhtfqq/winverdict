# WinVerdict Diagnostic Rules Catalog (9 Domains, 35 Rules)

Every rule in `winverdict-engine` is pure, deterministic, and stateless—operating exclusively on a captured `TelemetrySnapshot`. Titles, summaries and recommendations are available in English, Indonesian and Thai (`winverdict-core/src/i18n/findings.rs`); rule IDs, variant keys and evidence stay identical in every language.

| Rule ID | Domain | Severity | Trigger Condition | Score Impact |
| :--- | :--- | :--- | :--- | ---: |
| `BOOT-001` | Boot | Warning / Critical | Event ID `100` total boot time `> 30 s` (Warning) or `> 60 s` (Critical), logged within the last 30 days | 14 / 28 |
| `BOOT-002` | Boot | Warning | One or more Event ID `101` apps causing `>= 1,500 ms` boot degradation in the last 30 days, counted once per app | 12 |
| `BOOT-003` | Boot | Advisory / Warning | `> 8` enabled startup entries or `> 10` third-party auto-start services | 6 / 12 |
| `BOOT-004` | Boot | Advisory | Enabled third-party scheduled task repeating every `<= 15` minutes | 5 |
| `SHELL-001` | Boot | Advisory / Info | `> 9` third-party context menu handlers (Advisory, 4), `> 15` icon overlay handlers (Advisory, 3), or registrations whose DLL is missing (Info) | 0–4 |
| `CPU-001` | CPU | Warning / Critical | `MhzLimit < 80%` of `MaxMhz` on any single core, or `% Max Frequency < 70%` under `>= 25%` load | 14 / 25 |
| `CPU-002` | CPU | Warning | Processor Queue Length `> 2x` logical processors while CPU load is `>= 50%` | 12 |
| `CPU-003` | CPU | Info | VBS / HVCI (Memory Integrity) active *(transparent trade-off notice)* | 0 |
| `MEM-001` | Memory | Warning / Critical | Hard page faults (`Page Reads/sec > 25`) paired with `< 18%` available RAM | 16 / 30 |
| `MEM-002` | Memory | Warning / Critical | Commit Charge `> 80%` (Warning) or `> 92%` (Critical) of Commit Limit | 14 / 26 |
| `MEM-003` | Memory | Warning / Critical | Kernel Non-Paged Pool `> 1.5 GB` or `> 12%` of total physical RAM | 14 / 25 |
| `MEM-004` | Memory | Warning | Single process holding `> 10,000` handles or `> 3,000` GDI/USER objects | 10 |
| `MEM-005` | Memory | Advisory / Info | SMBIOS Type 17 single-channel RAM (`1` DIMM in `>= 2` slots) or underclocked speed | 6 / 0 |
| `PROC-001` | Process | Advisory / Warning | Background process sustaining `>= 12%` (or `>= 35%`) CPU during audit window | 8 / 16 |
| `PROC-002` | Process | Warning | Background process (not a Windows kernel or VM process) sustaining `>= 20 MB/s` combined Read + Write I/O | 12 |
| `PROC-003` | Process | Advisory | Process (not a Windows kernel or VM process) holding `>= 1.5 GB` Private RAM without Windows 11 EcoQoS active | 5 |
| `STOR-001` | Storage | Critical | OS drive reports `IncursSeekPenalty = true` (rotational HDD) | 35 |
| `STOR-002` | Storage | Warning / Critical | Volume free capacity `< 15%` (Warning) or `< 8%` / OS `< 10%` (Critical), unless `>= 100 GB` is still free | 14 / 26 |
| `STOR-003` | Storage | Warning / Critical | Disk latency `> 15 ms` (SSD) / `> 35 ms` (HDD), or avg queue depth `> 2.0` on an HDD | 12 / 22 |
| `STOR-004` | Storage | Warning / Critical | Global NTFS TRIM disabled (`DisableDeleteNotify != 0`) or drive temp `>= 70°C` | 10–20 |
| `STOR-005` | Storage | Advisory | `>= 5 GB` of safe-to-clean temporary, crash dump, shader cache, or Recycle Bin files | 6 |
| `KERN-001` | Kernel | Warning / Critical | Combined `% DPC Time + % Interrupt Time > 5%` (Warning) or `> 12%` (Critical) | 14 / 28 |
| `KERN-002` | Kernel | Advisory / Info | Global system timer resolution pinned at `<= 1.05 ms` via `NtQueryTimerResolution`; informational on PCs without a battery | 5 / 0 |
| `KERN-003` | Kernel | Advisory / Warning / Critical | Uncorrected WHEA errors, BugCheck `1001`, Kernel-Power `41`, or Minidumps in last 30 days (14 / 26); only corrected WHEA errors (4, or 10 from ten errors). Names the latest stop code, and for `0x113` the graphics card if parameters 3 and 4 are the PCI IDs of an installed one | 4–26 |
| `GPU-001` | GPU | Warning / Critical | Dedicated VRAM `>= 90%` of budget, or `>= 80%` with `>= 1 GB` shared RAM in use; only adapters with `>= 1 GB` dedicated VRAM | 14 / 24 |
| `GPU-002` | GPU | Warning / Info | Display refresh rate `>= 15 Hz` below maximum supported Hz at current resolution; informational while on battery, where Windows lowers it on purpose | 10 / 0 |
| `GPU-003` | GPU | Warning / Critical | GPU driver TDR resets (Display Event `4101`) logged in last 30 days | 14 / 25 |
| `GPU-004` | GPU | Advisory | Desktop Window Manager (`dwm.exe`) holding `>= 600 MB` Private RAM | 6 |
| `PWR-001` | Power | Advisory | Power Saver active on AC wall power, or High/Ultimate Performance active on battery (identified by scheme GUID, so it works in every Windows language) | 6 |
| `PWR-002` | Power | Advisory / Warning | Battery full-charge health `< 75%` of design capacity, or live discharge `>= 18 W` | 8–14 |
| `PWR-003` | Power | Advisory | Modern Standby (S0ix) wake churn (`>= 25` Event `507` exits in 7 days on battery PC) | 6 |
| `NET-001` | Network/OS | Warning | Physical NIC packet errors `>= 50` or discards `>= 500` that also exceed 0.1% of all packets, or wired Ethernet `<= 100 Mbps` | 10 |
| `REL-001` | Network/OS | Warning / Critical | System storage/NTFS error events (`7`, `51`, `55`, `153`) logged in last 14 days | 15 / 30 |
| `REL-002` | Network/OS | Warning | Repeated application crash/hang storm (`>= 5` Event `1000`/`1002` per app in 14 days) | 12 |
| `REL-003` | Network/OS | Advisory | Unbounded WSL2 `vmmem` `>= 30%` host RAM without `.wslconfig` cap, or Defender scan load | 6 |

## Scoring

- Every domain starts at 100 and loses the score impact of its findings. The overall score is the weighted average of the domains that could be measured.
- A report with at least one Critical finding never scores above 89, so it cannot be labelled "Healthy".
- Weights: Storage 18, Memory 16, Boot 14, Process 14, CPU 12, Kernel 8, GPU 8, Power 5, Network/OS 5.
- If no domain could be measured, the score is 0 instead of a misleading 100.

## Findings With a Safe Fix

| Finding | Action offered by "Preview Safe Fix ->" |
| :--- | :--- |
| `STOR-005` | Dry run for the largest cache location on the allowlist, or the Recycle Bin |
| `BOOT-003` | Dry run for disabling one enabled `HKCU` startup entry, preferring one that Windows blamed for a slow boot |
| `REL-003` (WSL2 variant) | Dry run for a `.wslconfig` memory limit based on the installed RAM |
