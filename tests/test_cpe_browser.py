"""Выбор компонента в окне узла: шаги «Семейство» и «Версия», когда выбирать нечего.

Пользователь выбирал производителя без семейств (или модель без версий)
и видел пустое поле, по которому непонятно, что в нём ничего нет.
Теперь такой шаг показывается серой плашкой «Нет: …» с подсказкой,
а заголовок шага получает пометку «не требуется».
"""

import unittest
import tkinter.messagebox as mb

import customtkinter as ctk

from helpers import build_test_board  # noqa: F401  (путь к проекту)

_ROOT = None


def setUpModule():
    global _ROOT
    for name in ("showerror", "showwarning", "showinfo"):
        setattr(mb, name, lambda *a, **k: None)
    _ROOT = ctk.CTk()
    _ROOT.withdraw()


def tearDownModule():
    try:
        _ROOT.destroy()
    except Exception:
        pass


class _FakeSource:
    """Источник компонентов: Cisco с семействами, TP-Link и отечественный без них."""

    def get_vendors(self, *a, **k):
        return ["cisco", "tp-link", "★ Элтекс"]

    def get_product_families(self, vendor, part=None, family_prefixes=None):
        if vendor == "cisco":
            return [("ISR", "integrated_services_router", 2)]
        return []

    def get_products_by_prefix(self, vendor, prefix, **k):
        return ["integrated_services_router_4331", "integrated_services_router_4451"]

    def get_products(self, vendor, **k):
        return {"tp-link": ["archer_c6"], "★ Элтекс": ["ESR-10"]}.get(vendor, [])

    def get_versions(self, vendor, product):
        if vendor == "cisco":
            return ["16.9", "17.3", "17.6"]
        return []

    def __getattr__(self, name):
        return lambda *a, **k: []


class CpeBrowserEmptyStepsTest(unittest.TestCase):

    def setUp(self):
        import dialogs.node_dialog as nd
        self.nd = nd
        self._orig = nd.ComponentSource
        nd.ComponentSource = _FakeSource
        board = build_test_board()
        self.dlg = nd.NodeCreationDialog(_ROOT, board, "Маршрутизатор")
        self.dlg.loading_active = False
        self.dlg.destroy_loading_and_create_widgets()
        self.dlg._show_tab("hw_router_platform")
        self.steps = self.dlg._cpe_steps["router_platform"]

    def tearDown(self):
        self.nd.ComponentSource = self._orig
        try:
            self.dlg.dialog.destroy()
        except Exception:
            pass

    def _cb(self, key):
        return self.steps[key][0]

    def _hint(self, key):
        return self.steps[key][1].cget("text")

    def _title(self, key):
        return self.steps["titles"][key].cget("text")

    def test_before_vendor_steps_say_what_to_choose_first(self):
        self.assertEqual(self._hint("vendor"), "3 производителя")
        for key in ("family", "product", "version"):
            self.assertFalse(self._cb(key).unavailable, key)
            self.assertIn("Сначала выберите", self._hint(key), key)
        self.assertEqual(self._title("family"), "2. Семейство")

    def test_vendor_without_families_marks_family_step_not_needed(self):
        self._cb("vendor").set("tp-link")
        family = self._cb("family")
        self.assertTrue(family.unavailable)
        self.assertIn("не делятся на семейства", family.unavailable_text)
        self.assertIn("не требуется", self._title("family"))
        self.assertIn("выберите модель ниже", self._hint("family"))
        # Список моделей открыт сразу
        self.assertFalse(self._cb("product").unavailable)
        self.assertEqual(self._cb("product")._values, ["archer_c6"])
        self.assertEqual(self._hint("product"), "1 модель")

    def test_model_without_versions_marks_version_step_not_needed(self):
        self._cb("vendor").set("tp-link")
        self._cb("product").set("archer_c6")
        version = self._cb("version")
        self.assertTrue(version.unavailable)
        self.assertIn("версии в базе не указаны", version.unavailable_text)
        self.assertIn("не требуется", self._title("version"))
        self.assertIn("компонент уже выбран", self._hint("version"))
        # Выбор сохранён без версии
        self.assertEqual(self.dlg.router_platform_var.get(),
                         "Tp-Link Archer C6||tp-link|archer_c6|")

    def test_russian_entry_explains_registry_has_no_versions(self):
        self._cb("vendor").set("★ Элтекс")
        self._cb("product").set("ESR-10")
        self.assertIn("в реестре отечественного ПО", self._cb("version").unavailable_text)
        self.assertTrue(self._cb("family").unavailable)

    def test_switching_to_vendor_with_families_restores_steps(self):
        self._cb("vendor").set("tp-link")
        self._cb("product").set("archer_c6")
        self._cb("vendor").set("cisco")
        family = self._cb("family")
        self.assertFalse(family.unavailable)
        self.assertEqual(self._title("family"), "2. Семейство")
        self.assertEqual(self._hint("family"), "1 семейство")
        self.assertFalse(self._cb("version").unavailable)
        self.assertEqual(self._title("version"), "4. Версия")

        family.set("ISR (2)")
        self.assertEqual(self._hint("product"), "2 модели")
        self._cb("product").set("integrated_services_router_4331")
        self.assertFalse(self._cb("version").unavailable)
        self.assertEqual(self._cb("version")._values, ["16.9", "17.3", "17.6"])
        self.assertTrue(self._hint("version").startswith("3 версии"))

    def _find_button(self, text):
        stack = [self.dlg.dialog]
        while stack:
            w = stack.pop()
            if isinstance(w, ctk.CTkButton) and w.cget("text") == text:
                return w
            stack.extend(w.winfo_children())
        self.fail(f"нет кнопки {text}")

    def test_reset_returns_normal_fields(self):
        self._cb("vendor").set("tp-link")
        self._cb("product").set("archer_c6")
        self._find_button("✕ Сбросить").invoke()
        self.assertEqual(self.dlg.router_platform_var.get(), "")
        for key in ("family", "product", "version"):
            self.assertFalse(self._cb(key).unavailable, key)
            self.assertIn("Сначала выберите", self._hint(key), key)
        self.assertEqual(self._title("family"), "2. Семейство")
        self.assertEqual(self._title("version"), "4. Версия")

    def test_typing_vendor_name_does_not_mark_steps_missing(self):
        """Пока имя набирается, шаги ждут выбора, а не показывают «Нет: …»."""
        self._cb("vendor").set("tp-li")
        for key in ("family", "product", "version"):
            self.assertFalse(self._cb(key).unavailable, key)
            self.assertIn("Сначала выберите", self._hint(key), key)
        self._cb("vendor").set("tp-link")
        self.assertTrue(self._cb("family").unavailable)
        # недописанная модель не становится выбором
        self._cb("product").set("arch")
        self.assertEqual(self.dlg.router_platform_var.get(), "")
        self.assertFalse(self._cb("version").unavailable)
        self._cb("product").set("archer_c6")
        self.assertTrue(self.dlg.router_platform_var.get().startswith("Tp-Link Archer C6"))

    def test_unavailable_dropdown_never_opens_popup(self):
        self._cb("vendor").set("tp-link")
        family = self._cb("family")
        family._show_popup(show_all=True)
        self.assertIsNone(family._popup)


class RuCountTest(unittest.TestCase):

    def test_forms(self):
        from dialogs.node_dialog import _ru_count
        forms = ("модель", "модели", "моделей")
        self.assertEqual(_ru_count(1, *forms), "1 модель")
        self.assertEqual(_ru_count(3, *forms), "3 модели")
        self.assertEqual(_ru_count(5, *forms), "5 моделей")
        self.assertEqual(_ru_count(11, *forms), "11 моделей")
        self.assertEqual(_ru_count(12, *forms), "12 моделей")
        self.assertEqual(_ru_count(21, *forms), "21 модель")
        self.assertEqual(_ru_count(104, *forms), "104 модели")
        self.assertEqual(_ru_count(0, *forms), "0 моделей")


if __name__ == "__main__":
    unittest.main()
