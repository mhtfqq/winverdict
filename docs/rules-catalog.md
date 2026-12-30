# WinVerdict Diagnostic Rules Catalog (`v0.1` Core)

Every rule in `winverdict-engine` is pure, deterministic, and stateless—operating exclusively on a captured `TelemetrySnapshot`.

| Rule ID | Domain | Severity | Trigger Condition | Score Impact |
| :--- | :--- | :--- | :--- | ---: |
| `BOOT-001` | Boot | Warning / Critical | Event ID `100` total boot time `> 30 s` (Warning) or `> 60 s` (Critical) | 14 / 28 |
| `BOOT-002` | Boot | Warning | One or more Event ID `101` apps causing `>= 1,500 ms` boot degradation | 12 |
| `BOOT-003` | Boot | Advisory / Warning | `> 8` enabled startup entries or `> 10` third-party auto-start services | 6 / 12 |
| `BOOT-004` | Boot | Advisory | Enabled third-party scheduled task repeating every `<= 15` minutes | 5 |
| `CPU-001` | CPU | Warning / Critical | `MhzLimit < 80%` of `MaxMhz`, or `% Max Frequency < 70%` under `>= 25%` load | 14 / 25 |
| `CPU-002` | CPU | Warning | Processor Queue Length `> 2x` physical cores | 12 |
| `CPU-003` | CPU | Info | VBS / HVCI (Memory Integrity) active *(transparent trade-off notice)* | 0 |
| `MEM-001` | Memory | Warning / Critical | Hard page faults (`Page Reads/sec > 25`) paired with `< 18%` available RAM | 16 / 30 |
| `MEM-002` | Memory | Warning / Critical | Commit Charge `> 80%` (Warning) or `> 92%` (Critical) of Commit Limit | 14 / 26 |
| `MEM-003` | Memory | Warning / Critical | Kernel Non-Paged Pool `> 1.5 GB` or `> 12%` of total physical RAM | 14 / 25 |
| `MEM-004` | Memory | Warning | Single process holding `> 10,000` handles or `> 3,000` GDI/USER objects | 10 |
| `MEM-005` | Memory | Advisory / Info | SMBIOS Type 17 single-channel RAM (`1` DIMM in `>= 2` slots) or underclocked speed | 6 / 0 |
| `PROC-001` | Process | Advisory / Warning | Background process sustaining `>= 12%` (or `>= 35%`) CPU during audit window | 8 / 16 |
| `PROC-002` | Process | Warning | Background process sustaining `>= 20 MB/s` combined Read + Write I/O | 12 |
| `PROC-003` | Process | Advisory | Process holding `>= 1.5 GB` Private RAM without Windows 11 EcoQoS active | 5 |
| `STOR-001` | Storage | Critical | OS drive reports `IncursSeekPenalty = true` (rotational HDD) | 35 |
| `STOR-002` | Storage | Warning / Critical | Volume free capacity `< 15%` (Warning) or `< 8%` / OS `< 10%` (Critical) | 14 / 26 |
| `STOR-003` | Storage | Warning / Critical | Disk latency `> 15 ms` (SSD) / `> 35 ms` (HDD) or avg queue depth `> 2.0` | 12 / 22 |
| `STOR-004` | Storage | Warning / Critical | Global NTFS TRIM disabled (`DisableDeleteNotify != 0`) or drive temp `>= 70°C` | 10–20 |
| `STOR-005` | Storage | Advisory | `>= 5 GB` of safe-to-clean temporary, crash dump, shader cache, or Recycle Bin files | 6 |
