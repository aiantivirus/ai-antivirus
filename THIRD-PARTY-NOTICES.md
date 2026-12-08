# Third-party components

AI Antivirus itself is licensed under [GPL-3.0](LICENSE). The release builds (`AIAntivirus.exe`, the
`AIAntivirusService` folder and the installer) also contain the open-source components below. Versions and
hashes are pinned in [`requirements.txt`](requirements.txt) and [`requirements-build.txt`](requirements-build.txt).
None of them is proprietary. Only the program's own executables are code-signed; these components are shipped
as their authors publish them.

| Component | Version | License | Source |
|---|---|---|---|
| CPython runtime | 3.12 | PSF-2.0 | https://www.python.org |
| PyInstaller bootloader | 6.22.3 | GPL-2.0 with the bootloader exception | https://pyinstaller.org |
| bottle | 0.13.5 | MIT | https://github.com/bottlepy/bottle |
| cffi | 2.1.1 | MIT-0 | https://github.com/python-cffi/cffi |
| clr_loader | 0.3.1 | MIT | https://github.com/pythonnet/clr-loader |
| pillow | 13.0.0 | MIT-CMU | https://github.com/python-pillow/Pillow |
| proxy_tools | 0.1.0 | MIT | https://github.com/jtushman/proxy_tools |
| psutil | 7.2.2 | BSD-3-Clause | https://github.com/giampaolo/psutil |
| pycparser | 3.12 | BSD-3-Clause | https://github.com/eliben/pycparser |
| pystray | 0.19.5 | LGPL-3.0 | https://github.com/moses-palmer/pystray |
| pythonnet | 3.2.1 | MIT | https://github.com/pythonnet/pythonnet |
| pywebview | 6.2.1 | BSD-3-Clause | https://github.com/r0x0r/pywebview |
| pywin32 | 312 | PSF-2.0 | https://github.com/mhammond/pywin32 |
| six | 1.17.0 | MIT | https://github.com/benjaminp/six |
| typing_extensions | 4.16.0 | PSF-2.0 | https://github.com/python/typing_extensions |
| yara-python (with YARA) | 4.5.4 | Apache-2.0 (YARA: BSD-3-Clause) | https://github.com/VirusTotal/yara-python |
| Inno Setup (installer runtime) | 6 | Inno Setup License (free, permissive) | https://jrsoftware.org/isinfo.php |

Not shipped in the builds, downloaded by the program after installation:

- YARA rules: [YARA Forge](https://github.com/YARAHQ/yara-forge) core set (each rule keeps the license of its author;
  see the YARA Forge repository).
- Malware hash lists: [MalwareBazaar](https://bazaar.abuse.ch) by abuse.ch, only with the user's own key.
- Microsoft WebView2 Runtime: installed from Microsoft by the installer, only if missing and only after the user agrees.
