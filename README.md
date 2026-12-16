# USB Shortcut Fix (Portable CLI v1.1)

**USB Shortcut Fix** is a zero-dependency, single-file portable forensic recovery and cleanup utility for Windows 10 and Windows 11. It safely detects and removes USB shortcut worms, recovers user files hidden inside malware vaults or invisible-Unicode folders, restores stripped file attributes, and provides a read-only Windows persistence audit - all 100% offline without executing any untrusted files.

---

## Key Features

- **Single-File Portable Architecture:** Ships as one self-contained hybrid Batch + PowerShell 5.1 file (`USB_Shortcut_Fix.bat`) requiring no installation, external modules, or temporary script extraction.
- **Static Binary `.lnk` Analysis (Zero Execution / Zero COM):** Parses `MS-SHLLINK` headers and structures directly from raw bytes to expose shortcuts invoking `cmd.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, or hidden USB executables/scripts - while preserving legitimate user shortcuts.
- **Vault & Invisible Folder Recovery:** Restores user data moved into worm vault directories (such as `Kaspersky PURE v3.0\Vault`, including nested vaults) and renames folders disguised with invisible Unicode characters (`U+200E`, `U+00A0`, whitespace/format characters) to `Recovered_Hidden_Folder` without overwriting existing files.
- **Safe Attribute Restoration:** Clears `ReadOnly`, `System`, and `Hidden` (`-R -S -H`) attributes on user files and folders while skipping protected operating system directories (`System Volume Information`, `$RECYCLE.BIN`).
- **Smart Drive Routing & Guardrails:**
  - **OS Drive (`C:`):** Blocks USB deletion logic and offers a **Read-Only Windows Persistence Audit** covering active processes, `Startup` folders, `Run`/`RunOnce`/`Winlogon` registry keys, non-Microsoft Scheduled Tasks, and WMI event subscriptions.
  - **Protected Boot Partitions (e.g., `UEFI_NTFS`, `EFI`):** Automatically blocks modifications to prevent boot damage.
  - **USB Removable & Non-OS Drives:** Performs a mandatory **Read-Only Scan** first and asks for explicit confirmation before modifying anything (with an extra `YES` confirmation gate on internal drives).
- **Host PC Pre-Flight Check & Surgical Disinfection (v1.1.0):** Before scanning a USB or data drive, performs a read-only check for confirmed `Kaspersky PURE v3.0` USB-worm artifacts on the host. If found, it warns that USB cleanup would be immediately undone by reinfection and offers an explicit `Y/N` surgical cleanup. Cleanup is limited to confirmed processes running from the known worm folder, Startup `.lnk` files whose static binary fields point to that folder, matching `Run`/`RunOnce` values, and the four known worm folders. Unknown scheduled tasks and healthy shortcuts are report-only and never removed; protected Windows and Program Files processes are never stopped.
- **Programmatic Data-Loss Prevention:** Verifies that malware `Vault` folders contain `0` remaining user items before deleting any malware container.
- **Automatic Forensic Logging:** Saves clean ASCII audit and cleanup reports in `USB_Shortcut_Fix_Logs` next to the tool (automatically falling back to `%USERPROFILE%\Desktop\USB_Shortcut_Fix_Logs` if run from a write-protected location).

---

## Quick Start (Pre-Built Release)

1. Download `USB_Shortcut_Fix.bat` from the **GitHub Releases** page.
2. Connect the affected USB flash drive (do **not** open or double-click any shortcuts inside the USB drive).
3. Double-click `USB_Shortcut_Fix.bat`.
4. Review the connected drives table and enter the target drive letter (for example, `E` to scan a USB drive, or `C` to run a read-only Windows persistence audit). For USB/data drives, resolve any confirmed Host PC pre-flight detection before cleaning the drive.
5. Review the **Read-Only Forensic Scan** summary, then enter `Y` when prompted (`Proceed with recovery and cleanup? [Y/N]`) to recover hidden files and remove confirmed threats.

---

## Building from Source

### Repository Layout

```text
.
|-- src/
|   |-- launcher.bat          # Clean CMD wrapper & in-memory PowerShell bootstrap
|   `-- usb_shortcut_fix.ps1  # Core forensic scan, recovery, and audit engine
|-- build.ps1                 # Single-file ASCII/CRLF bundler + AST syntax verifier
|-- .gitignore
|-- LICENSE
`-- README.md
```

### Build Steps

Run `build.ps1` using Windows PowerShell 5.1+:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

The build script merges `src/launcher.bat` and `src/usb_shortcut_fix.ps1` into `dist/USB_Shortcut_Fix.bat`, enforces pure 7-bit ASCII encoding (no UTF-8 BOM) with `CRLF` line endings, and validates the bundled payload with the PowerShell AST parser.

---

## Security & Safety Principles

- **100% Offline:** Makes zero network connections.
- **Non-Destructive First:** Every drive inspection starts in strict Read-Only mode.
- **No Antivirus Tampering:** Never disables or alters Windows Defender settings, and never reboots the system.
- **High-Confidence Host Cleanup Only:** Never stops processes from `C:\Windows\System32`, `C:\Windows\SysWOW64`, or `C:\Program Files`; never deletes unknown scheduled tasks or non-confirmed Startup shortcuts.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Sadeq AL-Salahey.
