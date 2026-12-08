# Installer

`aiantivirus.iss` builds one file, `AIAntivirusSetup-<version>.exe` (Inno Setup 6.3 or newer). It contains the build
bundle (`AIAntivirus.exe` + `AIAntivirusService\`, the layout of `dist\`) and has **no install logic of its own**:
the program installs itself and verifies itself against its manifest.

```
iscc /DAppVersion=0.2.17-beta /DBundleDir=<path to dist> installer\aiantivirus.iss
```

`/DAppVersion` goes into the file name, so no spaces (the workflow turns `0.2.17 beta` into `0.2.17-beta`).
Output goes to `installer\Output` (override with `/DOutDir=`). The `.iss` file must stay UTF-8 with BOM.

## What the installer does

1. Needs administrator rights, 64-bit Windows 10 or newer. Languages: English and Russian.
2. Creates a fresh folder under Setup's own temp folder and **closes it before unpacking**: owner Administrators,
   inheritance removed, only SYSTEM and Administrators have access. This is what `svcsetup.source_closed` requires
   of a build folder (see the comment in `PrepareStage`). Nothing is loosened in the program.
3. Unpacks the bundle there, resets explicit rights of the children, runs
   `AIAntivirusService.exe --install --quiet` from it and waits.
4. Checks WebView2 Evergreen (`pv` under `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`, machine-wide and per-user). If it
   is missing it offers to download Microsoft's bootstrapper and run it with `/silent /install`. If the user declines
   or the download fails, the installation continues and a note explains the window needs WebView2.
5. Start-menu shortcut (and an optional desktop one) to `C:\Program Files\AI Antivirus Window\AIAntivirus.exe`; at
   the end the window can be started without arguments, as the ordinary user.
6. Deletes the unpacked bundle.

## What the program installs

- service: `C:\Program Files\AI Antivirus\AIAntivirusService.exe` (Windows service "AI Antivirus");
- window: `C:\Program Files\AI Antivirus Window\AIAntivirus.exe`, autostart entry registered by the program;
- the installer itself keeps only its uninstaller in `C:\Program Files\AI Antivirus Setup`.

## Exit codes and the log

Exit code of `AIAntivirusService.exe --install --quiet`: `0` success, `3` the person pressed "No" (or did not answer
within 90 seconds) in the confirmation window, `1` any failure. The installer treats every non-zero code as failure,
shows a message and aborts.

The program always shows its own confirmation window ("AI Antivirus - service installation", Yes/No) when it runs in
a desktop session; `--quiet` only hides the final result. Setup warns the user before it appears. In a session with no
desktop (a service, SSH) there is no window. A fully silent Setup run (`/VERYSILENT`) in a desktop session therefore
still waits for that window (90 seconds, then counts as "No").

The reason for a failure is written to `<data folder>\install.log`. The data folder is the registry value
`HKLM\SOFTWARE\AI Antivirus\DataDir`; by default `C:\ProgramData\AI Antivirus Service`, or `D:\ai-antivirus-service`
when D: is a fixed NTFS disk. If the failure happens before the data folder exists, there is no log and the program
shows its own error window instead. Setup's own log (`SetupLogging=yes`) is in `%TEMP%\Setup Log <date>.txt`.

## Uninstall

"Apps and features" runs `C:\Program Files\AI Antivirus\AIAntivirusService.exe --remove --quiet`. The program copies
itself to a loader and returns at once, so the service and window are gone a few seconds after the uninstaller
closes. It asks for its own confirmation. **User data stays**: quarantine, logs and bases remain in the data folder
(the uninstaller shows its path); delete it by hand if you want.

## Not code-signed

Releases are not code-signed yet, so Windows SmartScreen will warn. Compare the SHA-256 with `SHA256SUMS.txt`
from the release.
