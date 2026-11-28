"""Окно схемы внутри программы — страница открывается не во внешнем браузере.

Схемы — это HTML-страницы (utils/*_html.py): Tkinter не нарисует их так же,
а браузер — рисует. Раньше страница открывалась в браузере по умолчанию
отдельной вкладкой. Теперь — в собственном окне программы на встроенном
движке (pywebview): в Windows это WebView2, тот же Chromium, что у Edge,
и в Windows 10/11 он уже установлен. В окне нет адресной строки и вкладок,
заголовок — «Схема ЭМВОС — АС ЦКБ». Так же устроены встроенные страницы
в Steam и других программах.

Окно работает в отдельном процессе. И у Tkinter, и у pywebview свой цикл
событий, и оба требуют главный поток — в одном процессе они не уживаются.
Процесс-окно читает свой stdin: программа закрылась (даже аварийно) —
канал рвётся, окно закрывается следом. Повторное открытие той же схемы
заменяет старое окно новым.

Если pywebview не установлен, встроенного движка нет (в Windows без WebView2
pywebview взял бы Internet Explorer, который эти страницы не покажет) или
окно не открылось — страница открывается в браузере, как раньше.

Запуск окна: из исходников — ``python -m utils.page_window <файл> <заголовок>``,
из собранного exe — ``<exe> --page-window <файл> <заголовок>`` (см. main.py).
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import traceback
import webbrowser
from pathlib import Path
from typing import Dict, Optional

APP_NAME = "АС ЦКБ"
FLAG = "--page-window"

# Коды выхода процесса-окна: окно не открылось — показать страницу в браузере
EXIT_FAILED = 2           # pywebview не запустился
EXIT_NO_ENGINE = 3        # нет WebView2, остался бы только Internet Explorer
SHOWN = "shown"           # строка в stdout: окно на экране

# Принудительно во внешнем браузере — на случай, если встроенное окно
# поведёт себя на каком-то компьютере плохо
ENV_EXTERNAL = "ASCKB_EXTERNAL_BROWSER"

_ROOT = Path(__file__).resolve().parent.parent
_LOG = os.path.join(tempfile.gettempdir(), "asckb_page_window.log")

_windows: Dict[str, subprocess.Popen] = {}
_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Сторона программы
# ---------------------------------------------------------------------------

def embedded_available() -> bool:
    """Есть ли встроенный движок страниц (пакет pywebview)."""
    if os.environ.get(ENV_EXTERNAL):
        return False
    try:
        return importlib.util.find_spec("webview") is not None
    except (ImportError, ValueError):
        return False


def open_in_browser(path: str) -> None:
    """Открывает страницу во внешнем браузере — как было раньше."""
    webbrowser.open(Path(path).resolve().as_uri())


def window_command(path: str, title: str) -> list:
    """Команда запуска процесса-окна: из исходников или из собранного exe."""
    if getattr(sys, "frozen", False):
        return [sys.executable, FLAG, path, title]
    return [sys.executable, "-m", "utils.page_window", path, title]


def open_page(path: str, title: str) -> None:
    """Показывает страницу схемы в окне программы (или в браузере).

    Args:
        path: путь к готовому HTML-файлу
        title: заголовок окна — «Схема ЭМВОС», «Маршруты УБИ»…
    """
    path = str(Path(path).resolve())
    if not embedded_available():
        open_in_browser(path)
        return

    # Та же схема открыта — старое окно закрываем: файл уже перезаписан
    with _lock:
        old = _windows.pop(path, None)
    if old is not None:
        _close(old)

    try:
        log = open(_LOG, "ab")
    except OSError:
        log = subprocess.DEVNULL
    try:
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        proc = subprocess.Popen(
            window_command(path, title), cwd=str(_ROOT),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
            creationflags=flags)
    except Exception:      # noqa: BLE001 — нет интерпретатора, запрет запуска…
        open_in_browser(path)
        return
    finally:
        if log is not subprocess.DEVNULL:
            log.close()

    proc.replaced = False
    with _lock:
        _windows[path] = proc
    threading.Thread(target=_watch, args=(proc, path), daemon=True).start()


def _watch(proc: subprocess.Popen, path: str) -> None:
    """Ждёт, пока окно покажется; не показалось — страница в браузере.

    stdout читается до конца, чтобы процесс-окно не встало на полном канале.
    """
    shown = False
    try:
        for line in proc.stdout:
            if not shown and line.strip() == SHOWN.encode():
                shown = True
    except Exception:      # noqa: BLE001 — канал закрыт
        pass
    finally:
        try:
            proc.stdout.close()
        except Exception:  # noqa: BLE001
            pass
    code = proc.wait()
    with _lock:
        if _windows.get(path) is proc:
            del _windows[path]
    try:
        proc.stdin.close()
    except Exception:      # noqa: BLE001
        pass
    if not shown and code != 0 and not proc.replaced:
        open_in_browser(path)


def _close(proc: subprocess.Popen) -> None:
    """Закрывает окно: обрыв stdin — сигнал процессу-окну закрыться."""
    proc.replaced = True
    try:
        proc.stdin.close()
    except Exception:      # noqa: BLE001
        pass


def close_all() -> None:
    """Закрывает все окна схем (при выходе из программы)."""
    with _lock:
        procs = list(_windows.values())
        _windows.clear()
    for proc in procs:
        _close(proc)


# ---------------------------------------------------------------------------
# Сторона окна (отдельный процесс)
# ---------------------------------------------------------------------------

def run_window(path: str, title: str) -> int:
    """Открывает окно со страницей и ждёт, пока его закроют.

    Returns:
        код выхода процесса: 0 — окно было, EXIT_FAILED / EXIT_NO_ENGINE —
        окно не открылось, программа покажет страницу в браузере
    """
    try:
        import webview
    except Exception:      # noqa: BLE001
        traceback.print_exc()
        return EXIT_FAILED

    state = {"engine": True}
    try:
        window = webview.create_window(
            f"{title} — {APP_NAME}", url=Path(path).resolve().as_uri(),
            width=1400, height=900, min_size=(800, 500), maximized=True,
            text_select=True,          # можно выделить и скопировать CVE
            zoomable=True,             # Ctrl + колесо — масштаб страницы
            background_color="#FFFFFF")

        def on_initialized(renderer):
            # Internet Explorer современную страницу не покажет
            if renderer == "mshtml":
                state["engine"] = False
                return False
            return True

        def on_shown():
            try:
                sys.stdout.write(SHOWN + "\n")
                sys.stdout.flush()
            except Exception:  # noqa: BLE001 — программа уже закрыта
                pass

        def watch_program():
            # Блокируется до обрыва канала: программа закрылась или
            # открывает эту схему заново
            try:
                sys.stdin.buffer.read()
            except Exception:  # noqa: BLE001
                pass
            try:
                window.destroy()
            except Exception:  # noqa: BLE001
                os._exit(0)

        window.events.initialized += on_initialized
        window.events.shown += on_shown
        threading.Thread(target=watch_program, daemon=True).start()
        webview.start(private_mode=True)
    except Exception:      # noqa: BLE001
        traceback.print_exc()
        return EXIT_FAILED
    return 0 if state["engine"] else EXIT_NO_ENGINE


def main(argv: Optional[list] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == FLAG:
        argv = argv[1:]
    if len(argv) < 2:
        sys.stderr.write("usage: page_window <file.html> <title>\n")
        return EXIT_FAILED
    return run_window(argv[0], argv[1])


if __name__ == "__main__":
    sys.exit(main())
