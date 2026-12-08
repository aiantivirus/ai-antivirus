# -*- coding: utf-8 -*-
"""Запись о выпуске программы: скачать, проверить подпись и разобрать (обновление программы, docs/UPDATES.md).

Запись — маленький JSON по HTTPS: https://aiantivirus.pages.dev/releases/<канал>.json. Доверие даёт только подпись
ключом из release_key.py, а не сайт: подменённая запись без подписи не принимается. Ключа нет — обновление отключено
(Disabled). Все тексты ошибок — по-русски, для показа человеку."""
import json
import re
import urllib.error
import urllib.request

from aiav.core import release_key, sigverify

BASE_URL = "https://aiantivirus.pages.dev/releases/"
CHANNELS = ("stable", "beta")
MANIFEST_LIMIT = 64 << 10  # запись выпуска больше 64 КиБ — не запись
FILE_LIMIT = 2 << 30       # заявленный размер файла выпуска не больше 2 ГиБ
TIMEOUT = 20
VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
HEX64 = re.compile(r"[0-9a-f]{64}")


class CloudError(RuntimeError):
    """Запись о выпуске не получена или не принята. Текст — для человека."""


class Disabled(CloudError):
    """Ключа выпусков нет в сборке: обновление отключено."""


def version_tuple(text):
    """«0.2.10 beta» → (0, 2, 10); пусто или без чисел → (). Как svcsetup.version_tuple (core не импортирует service)."""
    return tuple(int(x) for x in re.findall(r"\d+", str(text or ""))[:3])


def enabled():
    return len(release_key.PUBLIC_KEY) == sigverify.PUBLIC_HEX_LEN


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("перенаправление не на https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_urlopen(req, timeout):
    return urllib.request.build_opener(_HttpsOnly).open(req, timeout=timeout)


def _https(url):
    return isinstance(url, str) and url.lower().startswith("https://") and len(url) < 2048 and " " not in url


def _files(entry, what, required):
    if entry is None and not required:
        return None
    if not isinstance(entry, dict):
        raise CloudError(f"в записи о выпуске нет раздела «{what}»")
    urls, sha, size = entry.get("urls"), entry.get("sha256"), entry.get("size")
    if not (isinstance(urls, list) and urls and all(_https(u) for u in urls)):
        raise CloudError(f"в разделе «{what}» адреса не https или их нет")
    if not (isinstance(sha, str) and HEX64.fullmatch(sha)):
        raise CloudError(f"в разделе «{what}» неверная контрольная сумма")
    if not (isinstance(size, int) and not isinstance(size, bool) and 0 < size <= FILE_LIMIT):
        raise CloudError(f"в разделе «{what}» неверный размер")
    return entry


def validate(obj, channel):
    """Проверка полей уже подписанной записи. Возвращает obj или бросает CloudError."""
    if not VERSION_RE.fullmatch(str(obj.get("version", ""))):
        raise CloudError("в записи о выпуске неверный номер версии")
    if obj.get("channel") != channel:
        raise CloudError("запись относится к другому каналу выпусков")
    for key in ("published", "min_from"):
        if key in obj and not isinstance(obj[key], str):
            raise CloudError(f"в записи о выпуске неверное поле «{key}»")
    if obj.get("min_from") and not version_tuple(obj["min_from"]):
        raise CloudError("в записи о выпуске неверное поле «min_from»")
    notes = obj.get("notes", {})
    if not (isinstance(notes, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in notes.items())):
        raise CloudError("в записи о выпуске неверные заметки")
    _files(obj.get("bundle"), "bundle", True)
    _files(obj.get("setup"), "setup", False)
    return obj


def fetch_manifest(channel="stable", urlopen=None):
    """Скачивает и проверяет запись о выпуске канала. Возвращает словарь; иначе Disabled или CloudError."""
    if not enabled():
        raise Disabled("Обновление отключено: в этой сборке нет ключа выпусков.")
    if channel not in CHANNELS:
        raise CloudError("неизвестный канал выпусков")
    url = f"{BASE_URL}{channel}.json"
    req = urllib.request.Request(url, headers={"User-Agent": "aiav-updater", "Accept": "application/json"})
    try:
        with (urlopen or _default_urlopen)(req, timeout=TIMEOUT) as r:
            final = r.geturl() if hasattr(r, "geturl") else url
            if not str(final).lower().startswith("https://"):
                raise CloudError("сервер ответил не по https")
            raw = r.read(MANIFEST_LIMIT + 1)
    except CloudError:
        raise
    except Exception as e:
        raise CloudError("Не удалось связаться с сервером обновлений: " + str(e)[:120])
    if len(raw) > MANIFEST_LIMIT:
        raise CloudError("запись о выпуске слишком большая")
    try:
        obj = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise CloudError("запись о выпуске повреждена")
    if not isinstance(obj, dict):
        raise CloudError("запись о выпуске повреждена")
    return accept(obj, channel)


def accept(obj, channel):
    """Подпись и поля записи о выпуске. Запись, прочитанная не с сервера (из кэша), проходит ту же проверку."""
    if not enabled():
        raise Disabled("Обновление отключено: в этой сборке нет ключа выпусков.")
    sig = obj.get("sig") if isinstance(obj, dict) else None
    if not (isinstance(sig, str) and sigverify.verify(release_key.PUBLIC_KEY, sigverify.canonical(obj), sig)):
        raise CloudError("подпись записи о выпуске не подошла — обновление не принято")
    return validate(obj, channel)


def is_newer(manifest, current_version):
    new = version_tuple(manifest.get("version"))
    return bool(new) and new > version_tuple(current_version)


def can_update_from(manifest, current_version):
    """False, если текущая версия старее min_from: ей нужен промежуточный выпуск."""
    low = version_tuple(manifest.get("min_from"))
    return not low or version_tuple(current_version) >= low
