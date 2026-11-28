"""Общие помощники для тестов: сборка схем без открытия окон.

Запуск всех тестов из корня проекта:
    python -m unittest discover -s tests -v
"""
import json
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Модели иногда показывают messagebox при ошибке — в тестах окна не нужны
import tkinter.messagebox as _mb  # noqa: E402
_mb.showerror = lambda *a, **k: None
_mb.showinfo = lambda *a, **k: None
_mb.showwarning = lambda *a, **k: None
_mb.askyesno = lambda *a, **k: True

from models.zone import Board, Zone  # noqa: E402
from models.node import Node  # noqa: E402


def build_test_board():
    """Тестовая схема — та же, что строит кнопка «Тестовая схема»."""
    from views.canvas_view import CanvasView
    fake = types.SimpleNamespace()
    fake.board = Board()
    fake.redraw = lambda: None
    fake.selected_node_id = None
    fake.selected_zone_id = None
    CanvasView.build_test_topology(fake)
    return fake.board


def build_complex_board():
    """Сложная тестовая схема (кнопка «Сложная тестовая схема»): (board, узлы по ключам)."""
    from config.complex_scheme import build_complex_scheme
    board = Board()
    nodes = build_complex_scheme(board)
    return board, nodes


def load_board(path):
    """Открывает сохранённую схему (.json)."""
    board = Board()
    with open(path, encoding="utf-8") as fh:
        board.load_from_dict(json.load(fh))
    return board


def new_board():
    """Пустая схема с одной зоной ТИМ; возвращает (board, zone)."""
    from utils.generators import uid
    board = Board()
    zone = Zone(id=uid(), name="", x=0, y=0, width=4000, height=4000,
                zone_type="tim", zone_subtype="ТИМ1 - ЛВС", zone_number=1,
                description="")
    board.add_zone(zone)
    return board, zone


def add_preset_node(board, zone, preset, name=None, node_type=None):
    """Добавляет узел из пресета config/presets.py."""
    from config.presets import apply_preset
    from utils.generators import uid
    node = Node(id=uid(), type=node_type or preset["type"],
                name=name or preset["name"], zone=zone, position=(100, 100))
    apply_preset(node, preset)
    board.add_node(node)
    return node
