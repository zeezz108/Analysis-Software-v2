"""Заплатки CustomTkinter: обращения к уже закрытым окнам.

На Windows CTkToplevel перекрашивает заголовок окна под тему: прячет окно,
меняет цвет, вызывает update() и через 5–10 мс показывает окно снова и
возвращает фокус. Если окно за это время успело закрыться — например,
окно с полоской загрузки, когда расчёт закончился и схема открылась, —
отложенные вызовы обращаются к несуществующему окну, и в консоль падает
«TclError: bad window path name ".!ctktoplevel4"». Работе программы это
не мешает, но выглядит как авария.

apply() делает эти отложенные вызовы безопасными: показать окно и вернуть
фокус — только если окно ещё существует.
"""

from __future__ import annotations

import tkinter as tk

_applied = False


def _exists(widget) -> bool:
    try:
        return bool(widget.winfo_exists())
    except tk.TclError:
        return False


def apply() -> None:
    """Ставит заплатки один раз (повторный вызов ничего не делает)."""
    global _applied
    if _applied:
        return
    _applied = True

    # Фокус на закрытый виджет — молча ничего не делаем
    original_focus = tk.Misc.focus_set

    def safe_focus_set(self):
        try:
            return original_focus(self)
        except tk.TclError:
            return None

    tk.Misc.focus_set = safe_focus_set
    tk.Misc.focus = safe_focus_set

    try:
        import customtkinter as ctk
    except Exception:      # noqa: BLE001 — без CustomTkinter чинить нечего
        return
    toplevel = ctk.CTkToplevel

    # Вернуть окно после перекраски заголовка — только если оно ещё есть
    original_revert = getattr(toplevel,
                              "_revert_withdraw_after_windows_set_titlebar_color", None)
    if original_revert is not None:
        def safe_revert(self):
            if not _exists(self):
                return
            try:
                original_revert(self)
            except tk.TclError:
                pass
        toplevel._revert_withdraw_after_windows_set_titlebar_color = safe_revert

    # Перекраска заголовка закрытого окна — пропускаем
    original_titlebar = getattr(toplevel, "_windows_set_titlebar_color", None)
    if original_titlebar is not None:
        def safe_titlebar(self, color_mode):
            if not _exists(self):
                return
            try:
                original_titlebar(self, color_mode)
            except tk.TclError:
                pass
        toplevel._windows_set_titlebar_color = safe_titlebar
