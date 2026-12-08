# AI Antivirus

**An antivirus that explains.** A home antivirus with AI for Windows 10/11. On every finding it answers three
questions in plain words: what happened, how bad it is, and what to do. It works next to Microsoft Defender and
does not replace it.

Status: **0.3.0**. Interface language: Russian and English (chosen automatically from the Windows language, switchable in the window; some messages that come from the engine and the service are still Russian). Releases are not code-signed yet.

[Русский](#русский) · [Site](https://aiantivirus.pages.dev)

## Principles

1. Nothing is deleted without a human. Automation only does reversible things (quarantine).
2. The model has no hands: it reads a digest and answers with strict JSON. It can raise an alarm, never lower one.
3. Data does not leave the machine without explicit permission.

## How it works

Two programs. The **service** runs as LocalSystem from boot and only watches and records: new files, process
starts, PowerShell scripts, autoruns. The **window** runs with the user's rights: it shows findings, asks the
human and acts (quarantine, restore, stop a process, ask the model). Anything that needs administrator rights is
done by a short elevated process after a Windows (UAC) prompt.

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/PRODUCT.md`](docs/PRODUCT.md),
[`docs/VISION.md`](docs/VISION.md) (in Russian).

## Build from source

Windows x64, Python 3.12. Package versions and hashes are pinned in `requirements*.txt`.

```powershell
python -m unittest discover -s tests                             # unit tests
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1    # build: dist\AIAntivirus.exe and dist\AIAntivirusService\
python run_window.py --watch                                     # run the window from source
```

## Contributing

Read [`AGENTS.md`](AGENTS.md) first: it holds the rules that must not be broken, the code map and the layer
boundaries (in Russian). Open tasks: [`docs/BACKLOG.md`](docs/BACKLOG.md).

Security issues: please report privately through GitHub Security Advisories of this repository, not in public issues.

## Download, privacy, uninstall

Releases: [GitHub Releases](https://github.com/aiantivirus/ai-antivirus/releases) and the
[download page](https://aiantivirus.pages.dev/en/download/), each file with its SHA-256. By default the program sends
nothing about you, your files or findings off the computer; AI analysis is used only when you click "Explain" or turn
on AI triage ([privacy policy](https://aiantivirus.pages.dev/en/privacy/)). To uninstall: Windows Settings → Apps →
AI Antivirus.

## License and code signing

[GPL-3.0](LICENSE); third-party components: [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

[Code signing policy](CODE_SIGNING_POLICY.md). Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org) (applied for; releases are unsigned until it is accepted).

---

## Русский

**Антивирус, который объясняет.** Домашний антивирус с ИИ для Windows 10/11. На каждую находку он отвечает
простыми словами на три вопроса: что произошло, насколько это плохо и что сделать. Работает рядом с Защитником
Windows и его не заменяет.

Состояние: **0.3.0**. Выпуски пока не подписаны.

### Правила, которые не меняются

1. Ничего не удаляется без человека. Автоматика делает только обратимое (карантин).
2. Модель не имеет рук: читает выжимку и отвечает строгим JSON. Поднять тревогу может, снять — нет.
3. Данные не уходят с машины без явного разрешения.

### Как устроено

Две программы. **Служба** работает от имени системы с загрузки компьютера и только наблюдает и записывает:
новые файлы, запуски программ, скрипты PowerShell, автозагрузку. **Окно** работает с правами пользователя:
показывает находки, спрашивает человека и действует. Всё, что требует прав администратора, делает короткий
отдельный процесс после запроса Windows (UAC).

Подробно: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/PRODUCT.md`](docs/PRODUCT.md),
[`docs/VISION.md`](docs/VISION.md).

### Сборка из исходников

Windows x64, Python 3.12; команды — в разделе «Build from source» выше.

### Участие

Сначала [`AGENTS.md`](AGENTS.md): нерушимые правила, карта кода, границы слоёв. Задачи —
[`docs/BACKLOG.md`](docs/BACKLOG.md). Об уязвимостях сообщайте закрыто, через Security Advisories репозитория.
