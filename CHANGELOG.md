# Changelog

## 0.2.17 beta — first public source release

The project was developed privately through 0.2.16; this is the first version published as open source (GPL-3.0).

- Windows service (LocalSystem) with five sensors: new files, process starts (event 4688), PowerShell script
  blocks (4104), autoruns, and the control pipe.
- Window (WebView2) as the service client: findings, incidents, quarantine, autorun repair, AI explanation and triage.
- Verified install and update with rollback and downgrade protection.
- Fewer false alarms on installers and search tools; download progress for the full hash base.
- A window older than the installed service hands over to the installed one instead of offering its own old build.
