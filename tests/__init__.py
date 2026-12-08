"""Обвязка тестов (A13): до импорта движка папка данных направляется во временную, если AIAV_DATA не задана, —
иначе тесты пишут в настоящий журнал, настройки и карантин окна на этой машине.

Файлы тестов начинают с «import tests», чтобы обвязка срабатывала и при `python -m unittest tests.test_x`, и при
`python -m unittest discover -s tests` (там пакет tests не импортируется сам). Новый тест тоже начинает с этой строки;
проверяет это tests/test_data_isolation.py."""
import atexit
import os
import shutil
import tempfile

if not os.environ.get("AIAV_DATA"):
    _DATA = tempfile.mkdtemp(prefix="aiav-test-data-")
    os.environ["AIAV_DATA"] = _DATA
    atexit.register(shutil.rmtree, _DATA, ignore_errors=True)
