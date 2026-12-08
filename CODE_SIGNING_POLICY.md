# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

Status: the project has applied to the SignPath Foundation program. Until it is accepted, release files are
**not signed**; verify them by the SHA-256 published with each release (`SHA256SUMS.txt`). The release notes of
every version say whether its files are signed.

## What is signed

Only files built by the [`build`](.github/workflows/build.yml) workflow of this repository on GitHub-hosted
runners, from a tag `v*` on `main`:

- `AIAntivirus.exe` (the window) and `AIAntivirusService.exe` (the service), built from this repository's sources;
- `AIAntivirusSetup-<version>.exe`, the installer built from the two signed programs.

Third-party libraries shipped with the program (the Python runtime, pywin32, yara-python and others listed in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md)) are not signed by this project. Nothing built on a developer
machine is signed. Every signed file carries the product name `AI Antivirus` and the release version
([`tools/version_info.py`](tools/version_info.py)); SignPath checks this
([`.signpath/artifact-configurations/`](.signpath/artifact-configurations/)).

## How a release is signed

1. A version tag `v*` is pushed to a commit on `main`.
2. The workflow builds everything from source and sends the program exes to SignPath.
3. An approver checks that the signing request comes from the expected tag and workflow run and approves it by hand
   in SignPath. The workflow then builds the installer from the signed programs and sends it for a second approval.
4. The signed files are published as a GitHub Release with their SHA-256 sums.

## Team roles

- Committers and reviewers: [members of the aiantivirus organization](https://github.com/orgs/aiantivirus/people)
- Approvers: [owners of the aiantivirus organization](https://github.com/orgs/aiantivirus/people?query=role%3Aowner)

Changes from people outside the organization come as pull requests and are reviewed by a committer before merging.
All team members use multi-factor authentication on GitHub and on SignPath.

## Privacy policy

Full text: [aiantivirus.pages.dev/en/privacy](https://aiantivirus.pages.dev/en/privacy/).

This program will not transfer any information about the user, the computer, files or findings to other networked
systems unless specifically requested by the user or the person installing or operating it. In particular:

- **AI analysis** of a finding (the file path, the rules that fired and up to 4000 characters of a script or command
  line; never the file itself) is sent only to the model provider the user has configured, only when the user clicks
  "Explain" or has turned on "AI triages suspicious items itself" (off by default). A local model keeps everything on
  the computer.
- **Downloads.** The program downloads data on its own: YARA rules from [YARA Forge](https://github.com/YARAHQ/yara-forge)
  on GitHub, the signed release record from `aiantivirus.pages.dev` (update check), and, only if the user entered
  their own key, hash lists from [MalwareBazaar](https://bazaar.abuse.ch). These requests carry no data about the user,
  files or findings; the servers see the IP address, as with any download.
- No telemetry, no accounts, no advertising.

Services used and their policies: [GitHub](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement),
[Cloudflare](https://www.cloudflare.com/privacypolicy/), [abuse.ch](https://abuse.ch/privacy-policy/), and the AI
provider the user chooses (for example [Groq](https://groq.com/privacy-policy)).

## Changes to the system

The installer asks for administrator rights once (Windows UAC) and shows what it does: it installs the service and
the window, adds them to autostart and adds shortcuts. Turning on extra Windows logging (process start and PowerShell
script auditing) is a separate button in the window with its own confirmation. Uninstalling: Windows Settings → Apps →
AI Antivirus; it removes the service, the window and autostart and leaves the quarantine and logs on the disk.

## Reporting

Security issues and anything that looks wrong with a signed file: please report privately through
[GitHub Security Advisories](https://github.com/aiantivirus/ai-antivirus/security/advisories/new) of this repository.
