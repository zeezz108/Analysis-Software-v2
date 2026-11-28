"""Окно схемы внутри программы (utils/page_window.py).

Схемы открывались во внешнем браузере. Теперь — в окне программы на
встроенном движке (pywebview, в Windows — WebView2). Окно — отдельный
процесс: программа закрывается — канал stdin рвётся, окно закрывается
следом. Если встроенного движка нет или окно не открылось, страница,
как раньше, открывается в браузере.

Здесь вместо настоящего окна запускаются короткие сценарии Python,
которые ведут себя как процесс-окно: печатают «shown» и ждут закрытия
stdin или сразу выходят с кодом ошибки.
"""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import build_test_board  # noqa: F401  (путь к проекту)

from utils import page_window as pw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Окно показалось и ждёт закрытия программы
SHOWN_THEN_WAIT = "import sys; print('shown', flush=True); sys.stdin.read()"
# Встроенного движка нет (WebView2 отсутствует)
NO_ENGINE = "import sys; sys.exit(%d)" % pw.EXIT_NO_ENGINE
# Окно закрыли, но перед этим оно не успело показаться
FAIL_AFTER_CLOSE = "import sys; sys.stdin.read(); sys.exit(1)"


def wait_for(cond, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


class PageWindowTest(unittest.TestCase):

    def setUp(self):
        self.page = tempfile.NamedTemporaryFile(
            "w", suffix=".html", delete=False, encoding="utf-8")
        self.page.write("<!doctype html><title>t</title>")
        self.page.close()
        self.browser = []
        patches = [
            mock.patch.object(pw, "open_in_browser", self.browser.append),
            mock.patch.object(pw, "embedded_available", lambda: True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(pw.close_all)
        self.addCleanup(os.unlink, self.page.name)

    def _script(self, code):
        return mock.patch.object(pw, "window_command",
                                 lambda path, title: [sys.executable, "-c", code])

    def _proc(self):
        return pw._windows[os.path.realpath(self.page.name)]

    def test_without_engine_package_opens_browser(self):
        with mock.patch.object(pw, "embedded_available", lambda: False):
            pw.open_page(self.page.name, "Схема")
        self.assertEqual(self.browser, [os.path.realpath(self.page.name)])
        self.assertEqual(pw._windows, {})

    def test_env_forces_browser(self):
        mock.patch.stopall()
        with mock.patch.dict(os.environ, {pw.ENV_EXTERNAL: "1"}):
            self.assertFalse(pw.embedded_available())

    def test_window_failure_falls_back_to_browser(self):
        with self._script(NO_ENGINE):
            pw.open_page(self.page.name, "Схема ЭМВОС")
            proc = self._proc()
        self.assertTrue(wait_for(lambda: self.browser))
        self.assertEqual(proc.wait(5), pw.EXIT_NO_ENGINE)
        # закрывшееся окно больше не числится открытым
        self.assertTrue(wait_for(lambda: not pw._windows))

    def test_shown_window_closes_with_program_and_no_browser(self):
        with self._script(SHOWN_THEN_WAIT):
            pw.open_page(self.page.name, "Схема ЭМВОС")
            first = self._proc()
            time.sleep(0.5)
            self.assertIsNone(first.poll())          # окно открыто
            # повторное открытие той же схемы заменяет окно
            pw.open_page(self.page.name, "Схема ЭМВОС")
            second = self._proc()
        self.assertIsNot(first, second)
        self.assertEqual(first.wait(10), 0)
        self.assertIsNone(second.poll())
        pw.close_all()                               # программа закрывается
        self.assertEqual(second.wait(10), 0)
        time.sleep(0.3)
        self.assertEqual(self.browser, [])

    def test_replaced_window_never_opens_browser(self):
        with self._script(FAIL_AFTER_CLOSE):
            pw.open_page(self.page.name, "Схема")
        proc = self._proc()
        pw.close_all()
        self.assertEqual(proc.wait(10), 1)
        time.sleep(0.3)
        self.assertEqual(self.browser, [])

    def test_command_from_sources_and_from_exe(self):
        cmd = pw.window_command("C:/t/a.html", "Схема")
        self.assertEqual(cmd[1:3], ["-m", "utils.page_window"])
        with mock.patch.object(sys, "frozen", True, create=True):
            cmd = pw.window_command("C:/t/a.html", "Схема")
        self.assertEqual(cmd, [sys.executable, pw.FLAG, "C:/t/a.html", "Схема"])

    def test_main_without_arguments_reports_usage(self):
        self.assertEqual(pw.main([pw.FLAG]), pw.EXIT_FAILED)

    def test_main_py_handles_flag_before_starting_program(self):
        """exe с ключом --page-window — окно схемы, а не вторая программа."""
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "main.py"), pw.FLAG],
            cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, pw.EXIT_FAILED)
        self.assertIn("usage", result.stderr)


if __name__ == "__main__":
    unittest.main()
