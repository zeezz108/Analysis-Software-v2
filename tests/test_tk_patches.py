"""Заплатки CustomTkinter (utils/tk_patches.py).

На Windows окно загрузки, закрывшееся сразу после открытия, оставляло
отложенные вызовы CustomTkinter — показать окно и вернуть фокус. Они
обращались к уже закрытому окну, и в консоль падала
«TclError: bad window path name». Здесь эти вызовы делаются вручную
после закрытия окна — исключений быть не должно.
"""

import tkinter as tk
import unittest

import customtkinter as ctk

from helpers import build_test_board  # noqa: F401  (путь к проекту)
from utils import tk_patches


class TkPatchesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        tk_patches.apply()
        cls.root = ctk.CTk()
        cls.root.withdraw()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.root.destroy()
        except Exception:
            pass

    def test_calls_after_destroy_are_silent(self):
        window = ctk.CTkToplevel(self.root)
        entry = tk.Entry(window)
        entry.pack()
        self.root.update()
        window.destroy()
        # То, что CustomTkinter откладывает на 5–10 мс, — уже после закрытия
        window._windows_set_titlebar_color_called = True
        window._withdraw_called_after_windows_set_titlebar_color = False
        window._iconify_called_after_windows_set_titlebar_color = False
        window._state_before_windows_set_titlebar_color = "normal"
        window._revert_withdraw_after_windows_set_titlebar_color()
        window._windows_set_titlebar_color("dark")
        entry.focus()
        entry.focus_set()

    def test_focus_still_works_on_live_widget(self):
        window = ctk.CTkToplevel(self.root)
        entry = tk.Entry(window)
        entry.pack()
        self.root.update()
        entry.focus_set()
        self.root.update()
        window.destroy()

    def test_apply_twice(self):
        tk_patches.apply()
        tk_patches.apply()
        self.assertIs(tk.Misc.focus, tk.Misc.focus_set)


if __name__ == "__main__":
    unittest.main()
