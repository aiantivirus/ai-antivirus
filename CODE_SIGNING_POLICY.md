# Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

This policy takes effect once the project is accepted into the SignPath Foundation program. Until then
release binaries are **not signed**; verify them by the SHA-256 published with each release.

## What is signed

Only binaries built by this repository's GitHub Actions workflow from a tagged commit on `main`:
`AIAntivirus.exe`, the `AIAntivirusService` bundle and the installer. Nothing built on a developer machine is signed.

## Team roles

- Committers and reviewers: [members of the aiantivirus organization](https://github.com/orgs/aiantivirus/people)
- Approvers: [owners of the aiantivirus organization](https://github.com/orgs/aiantivirus/people)

All members use two-factor authentication on GitHub.

## Privacy

The program does not send data off the machine without the user's explicit choice. Details: `docs/PRODUCT.md`
(what is sent to a model when AI analysis is used) and the privacy page on the project site.
