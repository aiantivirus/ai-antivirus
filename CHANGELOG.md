# Changelog

## Unreleased

- Fixed: unsigned files of installed open-source programs (Git for Windows, MSYS2 tools) were reported as
  suspicious. In Program Files, for files owned by the system or administrators, a missing signature, high
  entropy and a moderate model score no longer add up to a finding; YARA rules, hashes and a confident model
  score still apply.
- Fixed: unsigned installers that carry an appended archive (such as the 7-Zip setup in Downloads) got the
  "packed or encrypted" weight from the archive itself. Entropy is now measured over the program image only
  (headers and sections), not over data appended after it.
- Fixed: webpack bundles of installed apps (for example the OneDrive preview pages) were reported as "script
  text hidden in character codes". Bundled string tables are normal there; the rule now skips webpack bundles.
- Fixed: folder scans followed junctions and symbolic links. The "Application Data" junction in a profile points
  to its own parent, so a full scan walked in circles and reported the same file up to eight times; links inside
  scanned folders are no longer followed (their targets are scanned by their real path).
- Fixed: files of Microsoft Store apps in WindowsApps were reported as unsigned. They are signed by their package:
  the scanner now checks the package signature and the block hashes of the file, offline.
- New: script heuristics for .js, .vbs, .hta, .bat/.cmd and .ps1 - combinations of what a script does (starts
  programs, downloads, hides its window) and how it is hidden (packed or encoded code). Scripts signed through the
  Windows catalog are not judged by them.
- New: zip archives are opened in memory and their contents are checked with the same rules, hash base and model;
  nothing is unpacked to disk. Archives, disk images and Office documents are now matched against the hash base
  and YARA rules.
- New: a static machine-learning model scores Windows programs without a valid signature (PE files up to 64 MB).
  A high score makes the file a threat, a middle score makes it suspicious; signed programs and the product's own
  builds are not scored, and the model never triggers automatic quarantine. Trained on the open EMBER2024 feature
  dataset (Apache-2.0, see NOTICE); no malware samples were used or shipped. Adds numpy to the build.
- New: "Full scan" button on the home and Scan pages: checks every fixed drive of the computer (network, removable
  and optical drives are left to "Folder…"). Can be stopped; what was already checked is shown.
- New: automatic response. When a file exactly matches the base of known malware, the program can move it to
  quarantine and end its process without waiting for a click; the person gets a notification and can restore the
  file. Off until chosen: on first start the window asks once ("Ask me" / "Stop it automatically"), the switch is
  on the Watch page. Windows programs, signed files and exclusions are never touched automatically; nothing is
  deleted for good.
- New: detection bench (`tools/bench/`): what the engine says about every file of a sample set, by file type and
  with or without the hash base; the same set checked by Microsoft Defender. For an isolated test machine only:
  samples are scanned, never started.
- Privacy: "AI triages suspicious items itself" is now **off by default**; findings go to a model only after the user
  turns it on or clicks "Explain". Users who never touched the switch get it off after the update.
- Privacy: a cloud model provider without an API key (the default Groq address) is no longer contacted at all.
  Before, the finding digest was sent and rejected with 401.
- Code signing preparation (SignPath Foundation): version resources (product name and version) in both exes and
  the installer; the build workflow signs the programs and the installer once SignPath is configured
  (`.signpath/`, `CODE_SIGNING_POLICY.md`); release notes say whether the files are signed.
- `LICENSE` (GPL-3.0 text) and `THIRD-PARTY-NOTICES.md` added to the repository.

## 0.3.0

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
