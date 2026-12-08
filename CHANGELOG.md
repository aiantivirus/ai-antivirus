# Changelog

## Unreleased

- Build from an elevated process (CI runner, administrator console): the build folder is now also owned by the
  builder when it is closed, so the install-time folder-rights check passes without being relaxed.
- Signed program updates (client side): release record verified with an ECDSA P-256 key through Windows CNG, bundle download with mirrors, hash and manifest checks, closed folder; installing still goes through the usual button, UAC and downgrade protection. Disabled until a release key is set in `aiav/core/release_key.py`. See `docs/UPDATES.md`.
- Program updates on the Service page: when a new version is available a compact block shows the version and release notes (in the window language) with Download and Install buttons and a progress line; hidden otherwise. The release check runs in a background thread (at most once per 24 h) and never blocks the window; the self-test modes do not touch the network.
- English interface: the window is available in Russian and English. The language is chosen automatically (Russian if Windows is set to Russian, Belarusian, Ukrainian or Kazakh, otherwise English) and can be switched with the selector in the sidebar. AI explanations follow the window language. Texts produced by the engine and the service (finding reasons, installer log lines, some error messages, tray menu) are still Russian; see `docs/BACKLOG.md`, section E.

## 0.2.17 beta — first public source release

The project was developed privately through 0.2.16; this is the first version published as open source (GPL-3.0).

- Windows service (LocalSystem) with five sensors: new files, process starts (event 4688), PowerShell script
  blocks (4104), autoruns, and the control pipe.
- Window (WebView2) as the service client: findings, incidents, quarantine, autorun repair, AI explanation and triage.
- Verified install and update with rollback and downgrade protection.
- Fewer false alarms on installers and search tools; download progress for the full hash base.
- A window older than the installed service hands over to the installed one instead of offering its own old build.
