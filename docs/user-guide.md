# WinVerdict User Guide

This guide covers WinVerdict 1.4.1. The screenshots show example data.

- [Install and start](#install-and-start)
- [Your first scan](#your-first-scan)
- [The tabs](#the-tabs)
- [File Search](#file-search)
- [Storage Analyzer](#storage-analyzer)
- [Safe Remediator](#safe-remediator)
- [Settings](#settings)
- [Command line](#command-line)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)

## Install and start

WinVerdict is one executable without an installer.

1. Get `winverdict.exe` from the [releases page](../../../releases), or [build it yourself](../README.md#build-from-source).
2. Start it with a double click. Administrator rights are not needed.

If you downloaded the file, compare its checksum with `SHA256SUMS.txt` from the same release:

```powershell
Get-FileHash .\winverdict-windows-x64.exe -Algorithm SHA256
```

The executable is not digitally signed, so Windows SmartScreen may warn about an unknown publisher.

## Your first scan

1. Choose **Quick Scan** in the toolbar. **Full Scan** samples for longer and also measures developer caches (npm, pip, Cargo, NuGet).
2. **Overview** shows the Health Score and the most important findings.
3. **Findings Explorer** shows the evidence, the threshold and a recommendation for each finding.

A scan only reads. To see what changed after a fix, scan again and compare both reports in **Compare & Export**.

![A finding with its evidence and recommendation](images/findings.png)

### Standard User or Administrator?

Most checks work as a Standard User. **Relaunch as Admin** additionally unlocks drive temperatures, boot event logs, details of protected processes and System Restore Points. Checks that need more rights are marked, and they do not lower the score.

## The tabs

| Tab | Purpose |
| :--- | :--- |
| Overview | Health Score, scores of the nine domains and top priorities. **Copy Summary** copies an anonymized summary for forums or support tickets. |
| Findings Explorer | All findings, with search and filters |
| Live Monitor | CPU, memory, disk and kernel latency every second, and processes every two seconds |
| System Forensics | The collected details: startup entries, scheduled tasks, shell extensions, drives, memory modules, kernel events, displays, battery and network |
| History & Trends | Health Score, boot duration, battery health and reclaimable storage over time |
| File Search | Finds files and folders by name |
| Storage Analyzer | Duplicate files, largest files and largest folders |
| Safe Remediator | Optional fixes with a preview, and the Undo Journal |
| Compare & Export | Compares two reports and exports JSON, Markdown or HTML |

![Trends over several scans](images/trends.png)

## File Search

Type a part of a name. Results appear while you type.

![File Search](images/search.png)

| You type | Finds |
| :--- | :--- |
| `layout` | Names that contain "layout", in upper or lower case |
| `report 2024` | Names that contain both words, in any order |
| `*.pdf` | Names that end in ".pdf" |
| `IMG_????.jpg` | `?` stands for exactly one character |

- The best matches come first. At most 200 are shown, together with the total count.
- **Show** opens the folder in Explorer. **Copy path** copies the full path.
- Only names are searched, not the contents of files.
- Fixed drives are included. USB sticks and network drives are not.

**The first time you open the tab**, WinVerdict lists all names once. This took up to about one minute on the test laptop with 3.1 million names. You can search in the meantime, but results are incomplete until each drive is shown as ready. Later sessions start with the stored index and only look at folders that changed since then, which usually takes a few seconds. Windows only remembers a limited number of changes. If there were more since the last session, for example after many hours of heavy use, the drive is listed completely again.

With 3.1 million names, the index uses about 200 MB of memory and 120 MB on the drive.

## Storage Analyzer

Choose a drive or folder, then **Analyze**. Nothing is analyzed until you start it.

![Storage Analyzer with duplicate files](images/storage.png)

- **Duplicate Files** lists files with the same type, size and content. The complete content is compared, not only the name or size.
- **Largest Files** lists sizes together with modification and creation times.
- **Largest Folders** shows what fills a folder. Click a folder to look inside.

### Deleting files

1. Select files. Nothing is selected in advance, and one copy of each duplicate cannot be selected.
2. Choose **Preview Deletion** and check the list.
3. Confirm. The files move to the Recycle Bin.

To bring them back, use **Roll Back** in the Undo Journal of the Safe Remediator, or restore them in the Recycle Bin. The space becomes free only when the Recycle Bin is emptied.

Files of Windows and applications, and drives without a usable Recycle Bin, are protected. See [SECURITY.md](../SECURITY.md) for all limits.

## Safe Remediator

Every action shows a dry-run preview first and runs only after **Confirm & Apply**.

| Action | Can it be undone? |
| :--- | :--- |
| Move selected files to the Recycle Bin | Yes, until the Recycle Bin is emptied |
| Turn a startup app of the current user on or off | Yes |
| Set a WSL2 memory limit in `.wslconfig` | Yes |
| Clean caches and temporary files | **No**, the files are deleted permanently |
| Empty the Recycle Bin | **No** |
| Create a System Restore Point | Not needed. It adds a restore point and requires Administrator mode. |

## Settings

- **Language:** `EN`, `ID` or `TH` in the toolbar.
- **Theme:** light or dark.
- **System tray:** off by default. When it is on, closing the window keeps WinVerdict in the notification area. Choose **Quit** in the tray menu to end it.
- **Notifications:** optional warnings about hot drives (Administrator mode) and memory shortage.
- **Scan history:** how many scan summaries to keep, or off.

## Command line

| Option | Effect |
| :--- | :--- |
| `--scan` | Runs an audit without the window |
| `--quick` | Uses shorter sampling and skips developer caches |
| `--anonymize` | Removes the user name, computer name and account IDs from exports |
| `--export-json <FILE>` | Writes a JSON report |
| `--export-md <FILE>` | Writes a Markdown report |
| `--export-html <FILE>` | Writes an HTML report in a single file |
| `--lang <en\|id\|th>` | Language of Markdown and HTML reports |
| `--compare <BEFORE> <AFTER>` | Compares two JSON reports |
| `--help`, `--version` | Shows help or the version |

```powershell
winverdict.exe --scan --quick --anonymize --export-json before.json --export-html report.html
winverdict.exe --compare before.json after.json
```

## Troubleshooting

**"VCRUNTIME140.dll was not found".** Install the [Microsoft Visual C++ Redistributable](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist). Many PCs already have it.

**A value is shown as not available.** The hardware does not report it, or it needs Administrator mode.

**A file is missing in File Search.** Check that its drive is a fixed drive and shown as ready. Folders that your account cannot open are not listed.

**An external hard disk cannot be ejected.** Windows may treat it as a fixed drive, which File Search watches. Quit WinVerdict, including its tray icon, and try again.

**An older version is still running.** Tray mode may keep it open. Choose **Quit** in the tray menu first.

## Uninstall

1. Quit WinVerdict, including its tray icon.
2. If you want to undo changes, roll them back in the Safe Remediator before you continue.
3. Delete `winverdict.exe` and the folder `%LOCALAPPDATA%\WinVerdict`. The folder contains settings, history, the search index and the Undo Journal.
