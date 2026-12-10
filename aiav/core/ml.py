"""Статическая модель для программ Windows (PE): оценка «похоже на вредоносную программу» без запуска файла.

Модель — деревья решений (LightGBM), обученные на открытом наборе признаков EMBER2024 (Apache-2.0, см. NOTICE);
сами признаки и предсказание считает aiav.core.pe_model на numpy и pefile. Модель только добавляет вес находке:
находки правил она не понижает, а решение «сам в карантин» (aiav.core.respond) по ней не принимается.

Пороги сняты на тестовых неделях набора (более поздних, чем обучающие) и на чистых файлах настоящей машины:
SUSPICIOUS — 1% ложных на наборе, THREAT — 0,1%.
"""
import threading

SUSPICIOUS = 0.589
THREAT = 0.980
MAX_SIZE = 64 * (1 << 20)   # дальше разбор файла занимает секунды; крупные файлы оценивают правила и хэши

_lock = threading.Lock()
_state = {"tried": False, "module": None, "error": ""}


def _load():
    with _lock:
        if not _state["tried"]:
            _state["tried"] = True
            try:
                from aiav.core import pe_model
                _state["module"] = pe_model
            except Exception as e:   # сборка без numpy/pefile или без файла модели: движок работает по правилам
                _state["error"] = f"{type(e).__name__}: {e}"[:200]
        return _state["module"]


def available():
    return _load() is not None


def status():
    """Строка для страницы «Обслуживание» и журналов: подключена ли модель."""
    return "" if available() else (_state["error"] or "модель не подключена")


def pe_score_bytes(data):
    """То же для программы в памяти (файл из архива)."""
    if len(data) > MAX_SIZE:
        return None
    module = _load()
    if module is None:
        return None
    try:
        value = module.score_bytes(data)
    except Exception:
        return None
    return None if value is None else float(value)


def pe_score(path, size):
    """Оценка от 0 до 1 или None: файл слишком велик, не разобрался как PE или модель не подключена."""
    if size > MAX_SIZE:
        return None
    module = _load()
    if module is None:
        return None
    try:
        value = module.score_file(str(path))
    except Exception:   # повреждённый или намеренно кривой файл не должен ронять проверку
        return None
    return None if value is None else float(value)
