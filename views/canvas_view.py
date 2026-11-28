"""
Модуль основного представления Canvas

Содержит класс CanvasView для отрисовки и управления схемой сети.
"""

import tkinter as tk
from tkinter import ttk, messagebox, Menu
import customtkinter as ctk
from PIL import Image, ImageTk
from typing import Optional, Tuple, List, Dict, Any
import os

from models.zone import Zone, Board
from models.node import Node
from models.link import Link
from database.cve_db import CVEDatabase
from dialogs.zone_dialog import ZoneCreationDialog
from dialogs.node_dialog import NodeCreationDialog, NodeTypeSelectionDialog
from dialogs.link_dialog import LinkPortSelectionDialog
from dialogs.firewall_dialog import FirewallDialog
from dialogs.vpn_dialog import VPNConfigDialog
from dialogs.security_passport_dialog import SecurityPassportDialog
from dialogs.properties_dialog import PropertiesDialog
from dialogs.routing_dialog import RoutingTableDialog
from dialogs.vm_dialog import VMManagementDialog
from views.context_menus import ZoneContextMenuHandler, NodeContextMenuHandler
from config.node_config import NODE_COLORS, NODE_TYPE_RUSSIAN, ICON_FILES, RESOURCES_DIR
from utils.theme import center_window


def connectivity_status_label(conn, nodes_by_id: Dict[str, Node]) -> Tuple[str, str]:
    """Подпись статуса пары в отчёте связности и тег цвета строки.

    «Маршрут» уточняется по транзитным узлам пути: через коммутатор,
    через маршрутизатор или через Интернет (раньше любой путь с транзитом
    подписывался «Через маршрутизатор», даже если там только коммутатор).
    """
    from models.connectivity_matrix import ConnectivityStatus
    if conn.status == ConnectivityStatus.ROUTED:
        transit = [nodes_by_id[n].type for n in conn.path_nodes[1:-1] if n in nodes_by_id]
        if "Router" in transit:
            return "Через маршрутизатор", "routed"
        if "Internet" in transit:
            return "Через Интернет", "routed"
        if transit and all(t == "Switch" for t in transit):
            return "Через коммутатор", "routed"
        return "Через промежуточные узлы", "routed"
    return {
        ConnectivityStatus.DIRECT: ("Прямое соединение", "direct"),
        ConnectivityStatus.VPN: ("VPN туннель", "vpn"),
        ConnectivityStatus.BLOCKED: ("Заблокировано", "blocked"),
        ConnectivityStatus.NONE: ("Нет связи", "none"),
    }.get(conn.status, ("???", "none"))


class CanvasView:
    """Основное представление для отрисовки и управления схемой."""

    NODE_COLORS = NODE_COLORS
    NODE_ICONS = {}
    ICON_BOUNDS_CACHE = {}

    # Размеры «мирового» холста (в логических координатах, без учёта зума)
    WORLD_WIDTH = 8000
    WORLD_HEIGHT = 6000

    # Дискретные уровни зума — шаг как у размерной сетки
    ZOOM_LEVELS = [0.25, 0.33, 0.5, 0.67, 0.75, 1.0, 1.25, 1.5, 2.0, 2.5, 3.0]
    ZOOM_DEFAULT = 1.0  # Стартовый зум 100%

    def __init__(self, root: tk.Tk, board: Board):
        self.root = root
        self.board = board

        self.selected_node_id: Optional[str] = None
        self.selected_zone_id: Optional[str] = None
        self.link_start_id: Optional[str] = None
        self.link_start_node: Optional[Node] = None
        self.mode = "idle"

        # Зум холста
        self.zoom = self.ZOOM_DEFAULT

        # Drag and drop
        self.dragging = False
        self.drag_node: Optional[Node] = None
        self.drag_offset: Tuple[float, float] = (0, 0)

        self.dragging_zone = False
        self.drag_zone: Optional[Zone] = None
        self.drag_zone_offset: Tuple[float, float] = (0, 0)

        # Ресайз зоны (ресайз узлов отключён по требованию)
        self.resizing_zone = False
        self.resize_zone: Optional[Zone] = None
        self.resize_zone_corner: Optional[str] = None
        self.resize_zone_start: Optional[Tuple] = None

        # Изолированный режим редактирования размера зоны (промт 8 №8)
        self.zone_edit_mode: bool = False          # True, если активен изолированный режим
        self.zone_edit_zone: Optional[Zone] = None  # Редактируемая зона
        self.zone_edit_original: Optional[Tuple[float, float, float, float]] = None  # Для отката (x,y,w,h)
        self.zone_edit_overlay = None              # Overlay-фрейм с кнопками Save/Cancel
        self._control_buttons: list = []           # Кнопки в control_frame — для временного disable

        # Creation modes
        self.creating_zone = False
        self.creating_zone_start: Optional[Tuple[float, float]] = None
        self.creating_zone_rect: Optional[int] = None
        self.show_zone_hint = True

        self.create_link_mode_active = False
        self.delete_link_mode_active = False
        self.link_removal_node1_id: Optional[str] = None

        self.temp_elements = []

        # Сетка привязки
        self.grid_size = 10  # Шаг сетки в пикселях (по умолчанию 10)
        self.grid_enabled = True

        try:
            self.db = CVEDatabase()
        except FileNotFoundError:
            self.db = None
            print("[WARN] База данных CVE не найдена")

        self.setup_ui()
        self.load_node_icons()
        self.redraw()

    def load_node_icons(self):
        """Загружает иконки для узлов."""
        for node_type, filename in ICON_FILES.items():
            try:
                icon_path = os.path.join(RESOURCES_DIR, filename)
                if os.path.exists(icon_path):
                    img = Image.open(icon_path)
                    self.NODE_ICONS[node_type] = img
                else:
                    self.NODE_ICONS[node_type] = None
            except Exception as e:
                print(f"Ошибка загрузки иконки {filename}: {e}")
                self.NODE_ICONS[node_type] = None

    def snap_to_grid(self, value: float) -> float:
        """Округляет значение к ближайшей точке сетки."""
        if not self.grid_enabled or self.grid_size <= 1:
            return value
        return round(value / self.grid_size) * self.grid_size

    def snap_size_to_grid(self, size: float) -> float:
        """Округляет размер к ближайшему значению, кратному сетке."""
        if not self.grid_enabled or self.grid_size <= 1:
            return size
        return max(self.grid_size, round(size / self.grid_size) * self.grid_size)

    def clamp_zone_move(self, zone: Zone, new_x: float, new_y: float) -> Tuple[float, float]:
        """Ограничивает перемещение зоны так, чтобы она не накладывалась на
        другие TIM-зоны (промт 9 №3).

        Axis-separated движение: сначала проверяем полное движение, затем —
        только по одной оси, что позволяет «скользить» вдоль края соседней
        зоны. Если обе оси блокированы — возвращается исходная позиция.
        """
        w, h = zone.width, zone.height
        # Полное движение
        if not self.board.zone_rect_overlaps_any(new_x, new_y, w, h, exclude_id=zone.id):
            return new_x, new_y

        old_x, old_y = zone.x, zone.y
        # Только по X
        if not self.board.zone_rect_overlaps_any(new_x, old_y, w, h, exclude_id=zone.id):
            return new_x, old_y
        # Только по Y
        if not self.board.zone_rect_overlaps_any(old_x, new_y, w, h, exclude_id=zone.id):
            return old_x, new_y
        # Обе оси блокированы
        return old_x, old_y

    # ===== Зум: преобразование координат «мира» и холста =====
    def w2c(self, v: float) -> float:
        """World -> Canvas: умножает мировую координату/размер на текущий зум."""
        return v * self.zoom

    def c2w(self, v: float) -> float:
        """Canvas -> World: делит координату холста на текущий зум."""
        return v / self.zoom if self.zoom else v

    def canvas_event_world(self, event) -> Tuple[float, float]:
        """Возвращает мировые координаты точки события."""
        cx = self.canvas.canvasx(event.x)
        cy = self.canvas.canvasy(event.y)
        return (self.c2w(cx), self.c2w(cy))

    def font_scaled(self, base_size: int, weight: str = "normal") -> tuple:
        """Возвращает кортеж шрифта с размером, скорректированным под текущий зум."""
        size = max(6, int(round(base_size * self.zoom)))
        if weight and weight != "normal":
            return ("Segoe UI", size, weight)
        return ("Segoe UI", size)

    _LINESPACE_CACHE: Dict[tuple, int] = {}

    def _text_linespace(self, font: tuple) -> int:
        """Высота строки шрифта в пикселях (с кешем — redraw вызывается часто)."""
        cached = self._LINESPACE_CACHE.get(font)
        if cached is None:
            try:
                import tkinter.font as tkfont
                cached = int(tkfont.Font(root=self.canvas, font=font).metrics("linespace"))
            except Exception:      # noqa: BLE001 — нет окна: оценка по размеру шрифта
                cached = int(round(abs(font[1]) * 1.4)) if len(font) > 1 else 12
            self._LINESPACE_CACHE[font] = cached
        return cached

    def update_scrollregion(self) -> None:
        """Обновляет область прокрутки холста под текущий зум."""
        try:
            self.canvas.configure(scrollregion=(
                0, 0,
                int(self.WORLD_WIDTH * self.zoom),
                int(self.WORLD_HEIGHT * self.zoom),
            ))
        except Exception:
            pass

    def _set_zoom(self, new_zoom: float, anchor_screen: Optional[Tuple[int, int]] = None) -> None:
        """Устанавливает новый уровень зума, стараясь сохранить точку под курсором."""
        new_zoom = max(self.ZOOM_LEVELS[0], min(self.ZOOM_LEVELS[-1], new_zoom))
        if abs(new_zoom - self.zoom) < 1e-6:
            return

        # Сохраняем мировую точку под якорем, чтобы не «уплывала» при зуме
        anchor_world = None
        if anchor_screen is not None:
            sx, sy = anchor_screen
            cx = self.canvas.canvasx(sx)
            cy = self.canvas.canvasy(sy)
            anchor_world = (self.c2w(cx), self.c2w(cy))

        # Фиксируем новый зум и обновляем scrollregion. Далее сначала
        # скроллим viewport на «куда нужно» (без рендера старого зума),
        # а только потом делаем redraw. Это устраняет «ghost frame»:
        # пользователь больше не видит промежуточный кадр, в котором
        # элементы нарисованы в новой позиции, а окно смотрит на старое.
        self.zoom = new_zoom
        self.clear_icon_bounds_cache()
        self.update_scrollregion()

        # Скроллим так, чтобы якорь остался под курсором — ДО redraw.
        if anchor_world is not None and anchor_screen is not None:
            new_cx = self.w2c(anchor_world[0])
            new_cy = self.w2c(anchor_world[1])
            region_w = max(1, self.WORLD_WIDTH * self.zoom)
            region_h = max(1, self.WORLD_HEIGHT * self.zoom)
            sx, sy = anchor_screen
            target_x = (new_cx - sx) / region_w
            target_y = (new_cy - sy) / region_h
            try:
                self.canvas.xview_moveto(max(0.0, min(1.0, target_x)))
                self.canvas.yview_moveto(max(0.0, min(1.0, target_y)))
            except Exception:
                pass

        # Теперь единым махом стираем старое и рисуем новое. Между delete
        # и create_* Tk не успевает вывести промежуточное состояние на экран,
        # т.к. мы не вызываем canvas.update() — обновление произойдёт на idle.
        self.redraw()

        # Обновляем индикатор зума, если он уже создан
        if hasattr(self, "zoom_label") and self.zoom_label is not None:
            try:
                self.zoom_label.configure(text=f"{int(round(self.zoom * 100))}%")
            except Exception:
                pass

    def zoom_in(self, anchor: Optional[Tuple[int, int]] = None) -> None:
        """Увеличивает зум до следующего уровня."""
        for level in self.ZOOM_LEVELS:
            if level > self.zoom + 1e-6:
                self._set_zoom(level, anchor_screen=anchor)
                return

    def zoom_out(self, anchor: Optional[Tuple[int, int]] = None) -> None:
        """Уменьшает зум до предыдущего уровня."""
        for level in reversed(self.ZOOM_LEVELS):
            if level < self.zoom - 1e-6:
                self._set_zoom(level, anchor_screen=anchor)
                return

    # ===== Обработчики колеса мыши =====
    def _on_mouse_wheel(self, event):
        """Колесо мыши — вертикальный скролл."""
        delta = int(-event.delta / 120) if event.delta else 0
        if delta:
            self.canvas.yview_scroll(delta, "units")
        return "break"

    def _on_shift_mouse_wheel(self, event):
        """Shift+колесо — горизонтальный скролл."""
        delta = int(-event.delta / 120) if event.delta else 0
        if delta:
            self.canvas.xview_scroll(delta, "units")
        return "break"

    def _on_ctrl_mouse_wheel(self, event):
        """Ctrl+колесо — зум с шагом (якорь — точка под курсором)."""
        anchor = (event.x, event.y)
        if event.delta > 0:
            self.zoom_in(anchor=anchor)
        elif event.delta < 0:
            self.zoom_out(anchor=anchor)
        return "break"

    def show_grid_settings(self):
        """Показывает окно настроек сетки."""
        dialog = ctk.CTkToplevel(self.root)
        dialog.title("Настройки сетки")
        dialog.geometry("300x200")
        dialog.resizable(False, False)
        dialog.transient(self.root)
        dialog.grab_set()

        center_window(dialog, 300, 200)

        ctk.CTkLabel(dialog, text="Настройки сетки", font=("Segoe UI", 16, "bold")).pack(pady=(15, 10))

        enabled_var = tk.BooleanVar(value=self.grid_enabled)
        ctk.CTkCheckBox(dialog, text="Привязка к сетке включена", variable=enabled_var).pack(pady=5)

        size_frame = ctk.CTkFrame(dialog, fg_color="transparent")
        size_frame.pack(pady=10)
        ctk.CTkLabel(size_frame, text="Шаг сетки (px):", font=("Segoe UI", 12)).pack(side=tk.LEFT, padx=5)
        size_var = tk.StringVar(value=str(self.grid_size))
        ctk.CTkEntry(size_frame, textvariable=size_var, width=60).pack(side=tk.LEFT, padx=5)

        def apply():
            self.grid_enabled = enabled_var.get()
            try:
                val = int(size_var.get())
                if 1 <= val <= 100:
                    self.grid_size = val
            except ValueError:
                pass
            # Привязать все существующие узлы к сетке
            if self.grid_enabled:
                for node in self.board.nodes:
                    nx, ny = node.position
                    node.position = (self.snap_to_grid(nx), self.snap_to_grid(ny))
                    w, h = node.size
                    node.size = (self.snap_size_to_grid(w), self.snap_size_to_grid(h))
                self.clear_icon_bounds_cache()
                self.redraw()
            dialog.destroy()

        ctk.CTkButton(dialog, text="Применить", command=apply, width=120).pack(pady=10)

    def show_scale_settings(self):
        """Показывает окно выбора масштаба интерфейса."""
        from utils.scaling import SCALE_OPTIONS, load_user_scale, save_user_scale, apply_scaling

        dialog = ctk.CTkToplevel(self.root)
        dialog.title("Масштаб интерфейса")
        dialog.geometry("350x250")
        dialog.resizable(False, False)
        dialog.transient(self.root)
        dialog.grab_set()

        center_window(dialog, 350, 250)

        ctk.CTkLabel(dialog, text="Масштаб интерфейса", font=("Segoe UI", 16, "bold")).pack(pady=(15, 5))
        ctk.CTkLabel(dialog, text="Выберите масштаб отображения элементов",
                     font=("Segoe UI", 11), text_color="gray").pack(pady=(0, 10))

        current_scale = load_user_scale()
        scale_var = tk.StringVar(value=current_scale)

        options = list(SCALE_OPTIONS.keys())
        combo = ctk.CTkComboBox(dialog, values=options, variable=scale_var,
                                width=200, state="readonly")
        combo.pack(pady=10)

        info_label = ctk.CTkLabel(dialog, text="Изменение вступит в силу после перезапуска",
                                  font=("Segoe UI", 10), text_color="gray")
        info_label.pack(pady=(0, 10))

        def apply_scale():
            chosen = scale_var.get()
            save_user_scale(chosen)
            apply_scaling(chosen)
            info_label.configure(text="Масштаб применён. Перезапустите для полного эффекта.",
                                text_color="#4CAF50")

        ctk.CTkButton(dialog, text="Применить", command=apply_scale, width=120).pack(pady=5)
        ctk.CTkButton(dialog, text="Закрыть", command=dialog.destroy,
                      width=100, fg_color="gray").pack(pady=5)

    def get_icon_bounds(self, node: Node):
        """Возвращает границы иконки узла для отрисовки соединений."""
        cache_key = f"{node.id}_{node.size[0]}_{node.size[1]}"

        if cache_key in self.ICON_BOUNDS_CACHE:
            bounds = self.ICON_BOUNDS_CACHE[cache_key]
            return (bounds[0] + node.position[0], bounds[1] + node.position[1],
                    bounds[2], bounds[3])

        icon = self.NODE_ICONS.get(node.type)
        if icon is None:
            return (node.position[0], node.position[1], node.size[0], node.size[1])

        try:
            img = icon.copy()
            img = img.resize((int(node.size[0]), int(node.size[1])), Image.Resampling.LANCZOS)

            if img.mode in ('RGBA', 'LA') or (img.mode == 'P' and 'transparency' in img.info):
                if img.mode != 'RGBA':
                    img = img.convert('RGBA')

                import warnings
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    data = list(img.getdata())

                min_x, min_y = node.size[0], node.size[1]
                max_x, max_y = 0, 0

                for y in range(img.height):
                    for x in range(img.width):
                        pixel = data[y * img.width + x]
                        if len(pixel) == 4 and pixel[3] > 0:
                            if x < min_x: min_x = x
                            if x > max_x: max_x = x
                            if y < min_y: min_y = y
                            if y > max_y: max_y = y

                if max_x >= min_x and max_y >= min_y:
                    width = max_x - min_x + 1
                    height = max_y - min_y + 1
                    padding = 2
                    min_x = max(0, min_x - padding)
                    min_y = max(0, min_y - padding)
                    width = min(node.size[0] - min_x, width + 2 * padding)
                    height = min(node.size[1] - min_y, height + 2 * padding)
                    bounds = (min_x, min_y, width, height)
                else:
                    bounds = (node.size[0] / 2 - 1, node.size[1] / 2 - 1, 2, 2)
            else:
                bounds = (0, 0, node.size[0], node.size[1])

            self.ICON_BOUNDS_CACHE[cache_key] = bounds
            return (bounds[0] + node.position[0], bounds[1] + node.position[1],
                    bounds[2], bounds[3])
        except Exception as e:
            print(f"Ошибка анализа границ иконки: {e}")
            return (node.position[0], node.position[1], node.size[0], node.size[1])

    def clear_icon_bounds_cache(self, node_id=None):
        if node_id:
            keys_to_delete = [k for k in self.ICON_BOUNDS_CACHE.keys() if k.startswith(node_id)]
            for key in keys_to_delete:
                del self.ICON_BOUNDS_CACHE[key]
        else:
            self.ICON_BOUNDS_CACHE.clear()

    def setup_ui(self):
        """Настраивает пользовательский интерфейс (промт 9 №7 — современный GUI).

        Структура окна:
        +-------------------+-------------------------------------+
        |  Sidebar (240px)  |  Canvas area                        |
        |  - brand          |                                     |
        |  - Section 1      |                                     |
        |    button         |       world canvas                  |
        |    button         |                                     |
        |  - Section 2      |                                     |
        |    ...            |                                     |
        |  <spacer>         |                                     |
        |  divider          |                                     |
        |  Theme toggle     |                                     |
        +-------------------+-------------------------------------+
        """
        from utils import theme

        self.root.title("Автоматизированная система построения цифровых карт безопасности")
        self.root.configure(fg_color=theme.color("window_bg"))

        # ===== Левая панель (фиксированная ширина 240px) =====
        control_frame = ctk.CTkFrame(
            self.root, width=240, fg_color=theme.color("sidebar_bg"),
            corner_radius=0, border_width=0
        )
        control_frame.pack(side=tk.LEFT, fill=tk.Y)
        control_frame.pack_propagate(False)
        self._control_frame = control_frame

        # --- Бренд/заголовок программы ---
        brand = ctk.CTkFrame(control_frame, fg_color="transparent")
        brand.pack(fill=tk.X, padx=18, pady=(20, 4))
        ctk.CTkLabel(
            brand, text="⬢  АС ЦКБ",
            font=("Segoe UI", 20, "bold"),
            text_color=theme.color("primary"),
            anchor="w",
        ).pack(fill=tk.X)
        ctk.CTkLabel(
            brand,
            text="Автоматизированная система\nпостроения цифровых карт\nбезопасности",
            font=("Segoe UI", 9),
            text_color=theme.color("text_secondary"),
            justify="left",
            anchor="w",
        ).pack(fill=tk.X, pady=(2, 14))

        # --- Сворачиваемые секции ---
        sec_file = self._make_collapsible_section(control_frame, "ФАЙЛ", expanded=False)
        self.btn_save = self._make_sidebar_button(
            sec_file, "💾  Сохранить схему", self.save_topology, variant="primary"
        )
        self.btn_load = self._make_sidebar_button(
            sec_file, "📂  Открыть схему", self.load_topology, variant="primary"
        )
        self.btn_test_topology = self._make_sidebar_button(
            sec_file, "🧪  Тестовая схема", self.build_test_topology, variant="primary"
        )
        self.btn_complex_topology = self._make_sidebar_button(
            sec_file, "🏢  Сложная тестовая схема", self.build_complex_test_topology,
            variant="primary"
        )

        sec_elem = self._make_collapsible_section(control_frame, "СОЗДАНИЕ", expanded=False)
        self.btn_add_zone = self._make_sidebar_button(
            sec_elem, "🗂  Структура РИС", self.start_zone_creation, variant="primary"
        )
        self.btn_add_node = self._make_sidebar_button(
            sec_elem, "➕  Добавить узел", self.show_add_node_dialog, variant="primary"
        )

        sec_conn = self._make_collapsible_section(control_frame, "СОЕДИНЕНИЯ", expanded=False)
        self.btn_create_link = self._make_sidebar_button(
            sec_conn, "🔗  Создать связь", self.toggle_create_link_mode, variant="primary"
        )
        self.btn_delete_link = self._make_sidebar_button(
            sec_conn, "✂  Удалить связь", self.toggle_delete_link_mode, variant="primary"
        )

        sec_actions = self._make_collapsible_section(control_frame, "ДЕЙСТВИЯ", expanded=False)
        self.btn_delete = self._make_sidebar_button(
            sec_actions, "🗑  Удалить выбранное", self.delete_selected, variant="danger"
        )
        self.btn_clear = self._make_sidebar_button(
            sec_actions, "⟲  Очистить всё", self.clear_all, variant="danger"
        )

        sec_analysis = self._make_collapsible_section(control_frame, "АНАЛИЗ", expanded=False)
        self.btn_connectivity = self._make_sidebar_button(
            sec_analysis, "📊  Анализ связности", self.show_connectivity_report, variant="primary"
        )
        self.btn_osi_decomposition = self._make_sidebar_button(
            sec_analysis, "🔬  Схема ЭМВОС", self.show_osi_decomposition, variant="primary"
        )
        self.btn_threat_graph_all = self._make_sidebar_button(
            sec_analysis, "🕸  Общий граф угроз", self.show_threat_graph_all, variant="primary"
        )
        self.btn_kka_routes = self._make_sidebar_button(
            sec_analysis, "🌊  Маршруты УБИ", self.show_kka_routes, variant="primary"
        )

        sec_settings = self._make_collapsible_section(control_frame, "НАСТРОЙКИ", expanded=False)
        self.btn_grid = self._make_sidebar_button(
            sec_settings, "⊞  Настройки сетки", self.show_grid_settings, variant="primary"
        )
        self.btn_scale = self._make_sidebar_button(
            sec_settings, "⇔  Масштаб интерфейса", self.show_scale_settings, variant="primary"
        )

        # Список кнопок для временной блокировки (изолированный режим зоны)
        self._control_buttons = [
            self.btn_add_zone, self.btn_add_node, self.btn_create_link,
            self.btn_delete_link, self.btn_delete, self.btn_clear,
            self.btn_connectivity, self.btn_osi_decomposition, self.btn_grid, self.btn_scale,
        ]

        # --- Spacer (растягивается, чтобы прижать theme-toggle и статус к низу) ---
        ctk.CTkFrame(control_frame, fg_color="transparent", height=1).pack(
            fill=tk.BOTH, expand=True
        )

        # --- Статус-текст (если понадобится) ---
        self.status_label = ctk.CTkLabel(
            control_frame, text="", font=("Segoe UI", 9),
            text_color=theme.color("text_muted"), anchor="w"
        )
        self.status_label.pack(fill=tk.X, padx=18, pady=(0, 4))

        # --- Разделитель перед кнопкой темы ---
        ctk.CTkFrame(
            control_frame, height=1, fg_color=theme.color("divider"),
        ).pack(fill=tk.X, padx=18, pady=(4, 10))

        # --- Переключатель темы (внизу слева — отделён как инструмент комфорта) ---
        theme_btn_text = "🌙  Тёмная тема" if theme.current_mode() == "light" else "☀  Светлая тема"
        self.btn_theme = self._make_sidebar_button(
            control_frame, theme_btn_text, self.toggle_theme, variant="ghost"
        )
        # Чуть больше отступ снизу для кнопки темы
        self.btn_theme.pack_configure(pady=(0, 18))

        # ===== Правая область — холст =====
        self._canvas_frame = ctk.CTkFrame(
            self.root, fg_color=theme.color("window_bg"), corner_radius=0, border_width=0
        )
        self._canvas_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        canvas_frame = self._canvas_frame

        # Внутренний отступ, чтобы холст стал «карточкой» с рамкой
        canvas_card = ctk.CTkFrame(
            canvas_frame, fg_color=theme.color("card_bg"),
            border_width=1, border_color=theme.color("card_border"),
            corner_radius=8
        )
        canvas_card.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        self._canvas_card = canvas_card

        # Скроллбары
        h_scroll = ttk.Scrollbar(canvas_card, orient=tk.HORIZONTAL)
        v_scroll = ttk.Scrollbar(canvas_card, orient=tk.VERTICAL)

        canvas_bg = theme.c("canvas_bg")
        self.canvas = tk.Canvas(
            canvas_card, bg=canvas_bg, width=1000, height=700,
            scrollregion=(0, 0, int(self.WORLD_WIDTH * self.zoom), int(self.WORLD_HEIGHT * self.zoom)),
            xscrollcommand=h_scroll.set, yscrollcommand=v_scroll.set,
            highlightthickness=0, bd=0,
        )

        h_scroll.config(command=self.canvas.xview)
        v_scroll.config(command=self.canvas.yview)

        h_scroll.pack(side=tk.BOTTOM, fill=tk.X, padx=8, pady=(0, 8))
        v_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 8), pady=(8, 0))
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0), pady=(8, 0))

        # Индикатор zoom
        zoom_bg = theme.c("card_bg")
        zoom_fg = theme.c("text_primary")
        self.zoom_label = tk.Label(
            self.canvas,
            text=f"{int(round(self.zoom * 100))}%",
            bg=zoom_bg, fg=zoom_fg,
            font=("Segoe UI", 10, "bold"),
            bd=1, relief=tk.SOLID, padx=8, pady=3
        )
        self.zoom_label.place(relx=1.0, rely=1.0, anchor="se", x=-14, y=-14)

        # Привязка событий
        self.canvas.bind("<Button-1>", self.on_canvas_click)
        self.canvas.bind("<B1-Motion>", self.on_canvas_drag)
        self.canvas.bind("<ButtonRelease-1>", self.on_canvas_release)
        self.canvas.bind("<Button-3>", self.on_canvas_right_click)
        self.canvas.bind("<Motion>", self.on_canvas_motion)
        self.canvas.bind("<Double-Button-1>", self.on_canvas_double_click)

        self.canvas.bind("<MouseWheel>", self._on_mouse_wheel)
        self.canvas.bind("<Shift-MouseWheel>", self._on_shift_mouse_wheel)
        self.canvas.bind("<Control-MouseWheel>", self._on_ctrl_mouse_wheel)
        self.canvas.bind("<Enter>", lambda e: self.canvas.focus_set())

    # -----------------------------------------------------------------------
    # Хелперы для современного sidebar
    # -----------------------------------------------------------------------

    def _sidebar_section_label(self, parent, text: str) -> None:
        """Заголовок секции в sidebar — мелкие uppercase буквы, muted-цвет."""
        from utils import theme
        ctk.CTkLabel(
            parent, text=text,
            font=("Segoe UI", 9, "bold"),
            text_color=theme.color("text_muted"),
            anchor="w",
        ).pack(fill=tk.X, padx=18, pady=(14, 4))

    def _make_collapsible_section(self, parent, title: str, expanded: bool = False):
        """Создаёт сворачиваемую секцию в sidebar. Возвращает frame для кнопок."""
        from utils import theme

        is_open = [expanded]
        arrow = ["▼" if expanded else "▶"]

        # Контейнер для кнопок
        content = ctk.CTkFrame(parent, fg_color="transparent")

        def toggle():
            is_open[0] = not is_open[0]
            if is_open[0]:
                arrow[0] = "▼"
                content.pack(fill=tk.X, after=header)
            else:
                arrow[0] = "▶"
                content.pack_forget()
            header.configure(text=f" {arrow[0]}  {title}")

        header = ctk.CTkButton(
            parent, text=f" {arrow[0]}  {title}",
            command=toggle,
            font=("Segoe UI", 14, "bold"),
            anchor="w",
            height=36,
            corner_radius=6,
            fg_color="transparent",
            hover_color=theme.color("ghost_hover"),
            text_color=theme.color("text_primary"),
        )
        header.pack(fill=tk.X, padx=8, pady=(10, 0))

        if expanded:
            content.pack(fill=tk.X, after=header)

        return content

    def _make_sidebar_button(self, parent, text: str, command, variant: str = "primary"):
        """Создаёт кнопку sidebar с единым стилем.

        variant:
            primary  — заливка цветом primary (синий), белый текст;
            accent   — фиолетовый акцент, белый текст;
            danger   — красная, белый текст;
            ghost    — прозрачный фон, текст primary; на hover — лёгкий фон.
        """
        from utils import theme

        if variant == "primary":
            fg = theme.color("primary")
            hover = theme.color("primary_hover")
            text_color = "#FFFFFF"
        elif variant == "accent":
            fg = theme.color("accent")
            hover = theme.color("accent_hover")
            text_color = "#FFFFFF"
        elif variant == "danger":
            fg = theme.color("danger")
            hover = theme.color("danger_hover")
            text_color = "#FFFFFF"
        elif variant == "ghost":
            fg = theme.color("ghost_bg")
            hover = theme.color("ghost_hover")
            text_color = theme.color("text_primary")
        else:
            fg = theme.color("primary")
            hover = theme.color("primary_hover")
            text_color = "#FFFFFF"

        btn = ctk.CTkButton(
            parent, text=text, command=command,
            fg_color=fg, hover_color=hover, text_color=text_color,
            font=("Segoe UI", 13),
            corner_radius=8, height=38, anchor="w",
        )
        btn.pack(fill=tk.X, padx=14, pady=3)
        return btn

    def toggle_theme(self) -> None:
        """Переключает тему light ↔ dark, обновляет кнопку и перерисовывает
        холст под новый фон (промт 9 №7)."""
        from utils import theme
        new_mode = "dark" if theme.current_mode() == "light" else "light"
        theme.apply_theme(new_mode)

        # Текст кнопки
        if new_mode == "light":
            self.btn_theme.configure(text="🌙  Тёмная тема")
        else:
            self.btn_theme.configure(text="☀  Светлая тема")

        # Фон холста — обычный tk.Canvas не умеет tuple-цвета, обновляем вручную
        try:
            self.canvas.configure(bg=theme.c("canvas_bg"))
        except Exception:
            pass
        # Индикатор zoom — тоже обычный tk.Label
        try:
            self.zoom_label.configure(bg=theme.c("card_bg"), fg=theme.c("text_primary"))
        except Exception:
            pass

        self.redraw()

    def start_zone_creation(self):
        self.mode = "creating_zone"
        self.creating_zone_start = None
        self.creating_zone_rect = None
        self.canvas.config(cursor="cross")

        if self.show_zone_hint:
            self.show_zone_creation_hint()

    def show_zone_creation_hint(self):
        """Окно-инструкция с 4 шагами в горизонтальном ряду (промт-стиль2)."""
        from utils.theme import color, style_dialog

        hint_window = ctk.CTkToplevel(self.root)
        hint_window.title("Создание зоны TIM")
        hint_window.resizable(False, False)
        hint_window.transient(self.root)
        hint_window.grab_set()
        hint_window.configure(fg_color=color("dialog_bg"))
        hint_window.protocol("WM_DELETE_WINDOW", lambda: self.cancel_zone_creation(hint_window))

        main = ctk.CTkFrame(hint_window, fg_color="transparent")
        main.pack(fill=tk.BOTH, expand=True, padx=24, pady=20)

        # Заголовок
        ctk.CTkLabel(main, text="Инструкция: Как создать новую зону TIM",
                      font=("Segoe UI", 16, "bold"), text_color=color("text_primary"),
                      anchor="w").pack(fill=tk.X, pady=(0, 20))

        # --- 4 шага в горизонтальном ряду ---
        steps_row = ctk.CTkFrame(main, fg_color="transparent")
        steps_row.pack(fill=tk.X, pady=(0, 24))
        for i in range(4):
            steps_row.grid_columnconfigure(i, weight=1, uniform="step")

        steps = [
            ("1", "Удерживайте ЛКМ\nна холсте"),
            ("2", "Перетащите для\nвыделения области"),
            ("3", "Отпустите кнопку\nв нужной точке"),
            ("4", "Укажите название\nи описание зоны"),
        ]
        for idx, (num, text) in enumerate(steps):
            step_frame = ctk.CTkFrame(steps_row, fg_color="transparent")
            step_frame.grid(row=0, column=idx, padx=6, sticky="n")

            # Кружок с номером
            circle = ctk.CTkFrame(step_frame, width=36, height=36,
                                   fg_color=color("primary"), corner_radius=18)
            circle.pack(pady=(0, 8))
            circle.pack_propagate(False)
            ctk.CTkLabel(circle, text=num, font=("Segoe UI", 14, "bold"),
                          text_color="#FFFFFF").pack(expand=True)

            ctk.CTkLabel(step_frame, text=text, font=("Segoe UI", 11),
                          text_color=color("text_secondary"),
                          justify="center", wraplength=140).pack()

        # --- Чекбокс + кнопка «Понятно» ---
        bottom = ctk.CTkFrame(main, fg_color="transparent")
        bottom.pack(fill=tk.X, side=tk.BOTTOM)

        self.dont_show_var = tk.BooleanVar(value=False)
        ctk.CTkSwitch(bottom, text="Не показывать эту подсказку в будущем",
                       variable=self.dont_show_var,
                       font=("Segoe UI", 11), text_color=color("text_muted")).pack(side=tk.LEFT)

        ctk.CTkButton(
            bottom, text="Понятно",
            command=lambda: self.close_hint_window(hint_window),
            fg_color=color("success"), hover_color=color("success_hover"),
            text_color="#FFFFFF", width=120, height=38,
            corner_radius=10, font=("Segoe UI", 13, "bold")
        ).pack(side=tk.RIGHT)

        style_dialog(hint_window, width=660, height=280)

    def show_osi_decomposition(self):
        """Открывает окно схемы разложения топологии по ЭМВОС."""
        from views.osi_canvas_view import show_osi_decomposition
        show_osi_decomposition(self.root, self.board)

    def show_threat_graph_all(self):
        """Открывает общий граф угроз — все узлы топологии сразу.

        Схема строится в браузере: там выбирается точка входа ω и цель,
        а маршруты УБИ пересчитываются на месте.
        """
        from views.threat_graph_all_view import show_threat_graph_all
        show_threat_graph_all(self.root, self.board)

    def show_kka_routes(self):
        """Считает маршруты распространения УБИ и открывает их в браузере.

        Сначала идёт поиск уязвимостей по базам CVE и БДУ — он показан
        отдельным окном с прогрессом, затем открывается страница с полем
        волны, целями и вектором ККА.
        """
        from views.kka_view import show_kka_routes
        show_kka_routes(self.root, self.board)

    def show_connectivity_report(self):
        """Показывает отчёт о сетевой связности в табличном виде."""
        from utils import theme
        from models.connectivity_matrix import ConnectivityStatus

        matrix = self.board.get_connectivity_matrix()
        nodes = self.board.nodes

        if not nodes:
            messagebox.showinfo("Анализ связности", "Нет узлов для анализа.")
            return

        report_window = ctk.CTkToplevel(self.root)
        report_window.title("Анализ сетевой связности")
        report_window.geometry("900x600")
        report_window.transient(self.root)
        report_window.configure(fg_color=theme.color("dialog_bg"))

        # Заголовок
        header = ctk.CTkFrame(report_window, fg_color="transparent")
        header.pack(fill=tk.X, padx=15, pady=(10, 5))

        ctk.CTkLabel(header, text="Матрица Сетевой Связности",
                      font=("Segoe UI", 18, "bold"),
                      text_color=theme.color("text_primary")).pack(side=tk.LEFT)

        # Легенда
        legend_frame = ctk.CTkFrame(report_window, fg_color="transparent")
        legend_frame.pack(fill=tk.X, padx=15, pady=(0, 10))

        legend_items = [
            ("Прямое", "#4CAF50"), ("Через узлы (коммутатор, маршрутизатор)", "#2196F3"),
            ("VPN", "#FF9800"), ("Заблокировано", "#F44336"), ("Нет связи", "#CCCCCC")
        ]
        for text, color in legend_items:
            lf = ctk.CTkFrame(legend_frame, fg_color="transparent")
            lf.pack(side=tk.LEFT, padx=8)
            ctk.CTkFrame(lf, width=14, height=14, fg_color=color, corner_radius=3).pack(side=tk.LEFT, padx=(0, 4))
            ctk.CTkLabel(lf, text=text, font=("Segoe UI", 10)).pack(side=tk.LEFT)

        # Таблица через Treeview
        tree_frame = ctk.CTkFrame(report_window)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=(0, 10))

        from utils.theme import sp
        style = ttk.Style()
        style.configure("Connectivity.Treeview", font=("Segoe UI", 10), rowheight=sp(28))
        style.configure("Connectivity.Treeview.Heading", font=("Segoe UI", 10, "bold"))

        columns = ("source", "target", "status", "reason")
        tree = ttk.Treeview(tree_frame, columns=columns, show="headings",
                            style="Connectivity.Treeview", height=20)

        tree.heading("source", text="Узел-источник")
        tree.heading("target", text="Узел-назначение")
        tree.heading("status", text="Статус связи")
        tree.heading("reason", text="Описание")

        tree.column("source", width=180, anchor="w")
        tree.column("target", width=180, anchor="w")
        tree.column("status", width=150, anchor="center")
        tree.column("reason", width=300, anchor="w")

        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Теги для цветовой индикации
        tree.tag_configure("direct", background="#E8F5E9", foreground="#1B5E20")
        tree.tag_configure("routed", background="#E3F2FD", foreground="#0D47A1")
        tree.tag_configure("vpn", background="#FFF3E0", foreground="#E65100")
        tree.tag_configure("blocked", background="#FFEBEE", foreground="#B71C1C")
        tree.tag_configure("none", background="#FAFAFA", foreground="#999999")

        nodes_dict = {n.id: n.name for n in nodes}
        nodes_by_id = {n.id: n for n in nodes}

        # Заполняем данные
        for (src_id, dst_id), conn in matrix.matrix.items():
            src_name = nodes_dict.get(src_id, src_id)
            dst_name = nodes_dict.get(dst_id, dst_id)
            status_text, tag = connectivity_status_label(conn, nodes_by_id)
            reason = conn.reason if conn.reason else "-"
            tree.insert("", tk.END, values=(src_name, dst_name, status_text, reason), tags=(tag,))

        # Статистика
        stats_frame = ctk.CTkFrame(report_window, fg_color="transparent")
        stats_frame.pack(fill=tk.X, padx=15, pady=(0, 10))

        total = len(matrix.matrix)
        direct_count = sum(1 for c in matrix.matrix.values() if c.status == ConnectivityStatus.DIRECT)
        routed_count = sum(1 for c in matrix.matrix.values() if c.status == ConnectivityStatus.ROUTED)
        vpn_count = sum(1 for c in matrix.matrix.values() if c.status == ConnectivityStatus.VPN)
        blocked_count = sum(1 for c in matrix.matrix.values() if c.status == ConnectivityStatus.BLOCKED)
        none_count = sum(1 for c in matrix.matrix.values() if c.status == ConnectivityStatus.NONE)

        stats_text = (
            f"Всего пар: {total}  |  "
            f"Прямых: {direct_count}  |  Маршрутов: {routed_count}  |  "
            f"VPN: {vpn_count}  |  Заблокировано: {blocked_count}  |  Нет связи: {none_count}"
        )
        ctk.CTkLabel(stats_frame, text=stats_text, font=("Segoe UI", 11)).pack(side=tk.LEFT)

    def cancel_zone_creation(self, hint_window):
        """Отменяет режим создания зоны и закрывает окно инструкции."""
        self.mode = "idle"
        self.creating_zone_start = None
        self.creating_zone_rect = None
        self.canvas.config(cursor="")
        hint_window.destroy()

    def close_hint_window(self, hint_window):
        if self.dont_show_var and self.dont_show_var.get():
            self.show_zone_hint = False
        hint_window.destroy()

    def toggle_create_link_mode(self):
        self.create_link_mode_active = not self.create_link_mode_active

        if self.create_link_mode_active:
            if self.delete_link_mode_active:
                self.delete_link_mode_active = False
                self.btn_delete_link.configure(fg_color="#1E88E5")
            self.btn_create_link.configure(fg_color="#4CAF50")
            self.mode = "create_link"
            self.link_start_id = None
            self.link_start_node = None
            self.canvas.config(cursor="dotbox")
            self.clear_temp_elements()
        else:
            self.btn_create_link.configure(fg_color="#1E88E5")
            self.mode = "idle"
            self.link_start_id = None
            self.link_start_node = None
            self.canvas.config(cursor="")
            self.clear_temp_elements()
            self.selected_node_id = None
            self.redraw()

    def toggle_delete_link_mode(self):
        self.delete_link_mode_active = not self.delete_link_mode_active

        if self.delete_link_mode_active:
            if self.create_link_mode_active:
                self.create_link_mode_active = False
                self.btn_create_link.configure(fg_color="#1E88E5")
            self.btn_delete_link.configure(fg_color="#4CAF50")
            self.mode = "delete_link"
            self.link_removal_node1_id = None
            self.canvas.config(cursor="dotbox")
            self.clear_temp_elements()
        else:
            self.btn_delete_link.configure(fg_color="#1E88E5")
            self.mode = "idle"
            self.link_removal_node1_id = None
            self.canvas.config(cursor="")
            self.clear_temp_elements()
            self.selected_node_id = None
            self.redraw()

    def show_add_node_dialog(self):
        try:
            type_dialog = NodeTypeSelectionDialog(self.root, self.board)
            self.root.wait_window(type_dialog.dialog)

            if not type_dialog.result:
                return

            selected_type = type_dialog.result

            if selected_type == "Сервер виртуализации":
                subtype_dialog = ctk.CTkToplevel(self.root)
                subtype_dialog.title("Выбор типа сервера виртуализации")
                subtype_dialog.geometry("400x220")
                subtype_dialog.transient(self.root)
                subtype_dialog.grab_set()

                center_window(subtype_dialog, 400, 220)

                main_frame = ctk.CTkFrame(subtype_dialog)
                main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

                ctk.CTkLabel(main_frame, text="Выберите тип сервера:", font=("Segoe UI", 14, "bold")).pack(pady=(0, 15))

                subtype_var = tk.StringVar(value="hypervisor")
                ctk.CTkRadioButton(main_frame, text="Гипервизор (VMware, Hyper-V, ...)", variable=subtype_var,
                                   value="hypervisor", font=("Segoe UI", 12)).pack(anchor=tk.W, pady=5)
                ctk.CTkRadioButton(main_frame, text="Контейнер (Docker, LXC, ...)", variable=subtype_var,
                                   value="container", font=("Segoe UI", 12)).pack(anchor=tk.W, pady=5)

                btn_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
                btn_frame.pack(fill=tk.X, pady=(15, 0))

                def on_subtype_ok():
                    chosen_subtype = subtype_var.get()
                    subtype_dialog.destroy()
                    dialog = NodeCreationDialog(self.root, self.board, selected_type)
                    dialog.virtualization_subtype = chosen_subtype
                    self.root.wait_window(dialog.dialog)
                    if dialog.result:
                        if self.board.add_node(dialog.result):
                            self.selected_node_id = dialog.result.id
                            self.redraw()

                ctk.CTkButton(btn_frame, text="OK", command=on_subtype_ok, width=100, fg_color="#4CAF50").pack(
                    side=tk.RIGHT, padx=5)
                ctk.CTkButton(btn_frame, text="Отмена", command=subtype_dialog.destroy, width=100,
                              fg_color="#F44336").pack(side=tk.RIGHT, padx=5)
                return

            dialog = NodeCreationDialog(self.root, self.board, selected_type)
            self.root.wait_window(dialog.dialog)

            if dialog.result:
                if self.board.add_node(dialog.result):
                    self.selected_node_id = dialog.result.id
                    self.selected_zone_id = None
                    self.redraw()
        except Exception as e:
            messagebox.showerror("Ошибка", f"Неожиданная ошибка: {str(e)}")

    def on_canvas_click(self, event):
        self.canvas.focus_set()
        x, y = self.canvas_event_world(event)

        # Изолированный режим редактирования размера зоны (промт 8 №8):
        # единственная разрешённая активность — тянуть за уголки этой зоны.
        if self.zone_edit_mode and self.zone_edit_zone is not None:
            corner = self.get_zone_corner_at(x, y, self.zone_edit_zone)
            edge = self.get_zone_edge_at(x, y, self.zone_edit_zone)
            if corner or edge:
                self.resizing_zone = True
                self.resize_zone = self.zone_edit_zone
                self.resize_zone_corner = corner or edge
                zone = self.zone_edit_zone
                self.resize_zone_start = (x, y, zone.x, zone.y, zone.width, zone.height)
            # Клики по всему остальному — игнорируются
            return

        if self.mode == "creating_zone":
            sx = self.snap_to_grid(x)
            sy = self.snap_to_grid(y)
            self.creating_zone_start = (sx, sy)
            self.creating_zone_rect = self.canvas.create_rectangle(
                self.w2c(sx), self.w2c(sy), self.w2c(sx), self.w2c(sy),
                outline="blue", dash=(2, 2), width=2)
            return

        if self.mode == "create_link":
            node = self.find_node_at(x, y)
            if node:
                if self.link_start_id is None:
                    self.link_start_id = node.id
                    self.link_start_node = node
                    self.selected_node_id = node.id
                    self.canvas.config(cursor="dot")
                    self.show_temp_link_start(node)
                else:
                    if self.link_start_id != node.id:
                        dialog = LinkPortSelectionDialog(self.root, self.link_start_node, node)
                        self.root.wait_window(dialog.dialog)
                        if dialog.result:
                            self.board.add_link(self.link_start_id, node.id, dialog.result)
                            self.redraw()
                    self.link_start_id = None
                    self.link_start_node = None
                    self.selected_node_id = None
                    self.canvas.config(cursor="dotbox")
                    self.clear_temp_elements()
                    self.redraw()
            else:
                self.link_start_id = None
                self.link_start_node = None
                self.clear_temp_elements()
                self.redraw()
            return

        if self.mode == "delete_link":
            node = self.find_node_at(x, y)
            if node:
                if self.link_removal_node1_id is None:
                    self.link_removal_node1_id = node.id
                    self.selected_node_id = node.id
                    self.redraw()
                else:
                    if self.link_removal_node1_id != node.id:
                        self.board.remove_link_between_nodes(self.link_removal_node1_id, node.id)
                        self.redraw()
                    self.link_removal_node1_id = None
                    self.selected_node_id = None
                    self.redraw()
            else:
                self.link_removal_node1_id = None
                self.redraw()
            return

        # Обычный режим
        node = self.find_node_at(x, y)
        if node:
            self.dragging = True
            self.drag_node = node
            self.selected_node_id = node.id
            self.selected_zone_id = None
            node_x, node_y = node.position
            self.drag_offset = (x - node_x, y - node_y)
            self.clear_temp_elements()
            # Синяя обводка при перетаскивании — сплошная (промт 8 #9)
            temp_rect = self.canvas.create_rectangle(
                self.w2c(node_x), self.w2c(node_y),
                self.w2c(node_x + node.size[0]), self.w2c(node_y + node.size[1]),
                outline="blue", width=2)
            self.temp_elements.append(temp_rect)
        else:
            zone = self.find_tim_zone_at(x, y)
            if zone:
                # Промт 8 №8: drag-resize зоны за уголки в обычном режиме отключён.
                # Ресайз зоны доступен только через ПКМ → «Изменить размер»
                # (изолированный режим). Остаётся только перетаскивание зоны.
                self.dragging_zone = True
                self.drag_zone = zone
                self.selected_zone_id = zone.id
                center_x, center_y = zone.center()
                self.drag_zone_offset = (x - center_x, y - center_y)
                self.clear_temp_elements()
                temp_rect = self.canvas.create_rectangle(
                    self.w2c(zone.x), self.w2c(zone.y),
                    self.w2c(zone.x + zone.width), self.w2c(zone.y + zone.height),
                    outline="purple", dash=(2, 2), width=2)
                self.temp_elements.append(temp_rect)
            else:
                self.selected_node_id = None
                self.selected_zone_id = None
                self.redraw()

    def on_canvas_drag(self, event):
        x, y = self.canvas_event_world(event)

        if self.mode == "creating_zone" and self.creating_zone_start and self.creating_zone_rect:
            start_x, start_y = self.creating_zone_start
            snap_x = self.snap_to_grid(x)
            snap_y = self.snap_to_grid(y)
            self.canvas.coords(self.creating_zone_rect,
                               self.w2c(start_x), self.w2c(start_y),
                               self.w2c(snap_x), self.w2c(snap_y))
            return

        if self.dragging and self.drag_node:
            new_x = self.snap_to_grid(x - self.drag_offset[0])
            new_y = self.snap_to_grid(y - self.drag_offset[1])
            zone = self.drag_node.zone
            if zone:
                new_x = max(zone.x, min(new_x, zone.x + zone.width - self.drag_node.size[0]))
                new_y = max(zone.y, min(new_y, zone.y + zone.height - self.drag_node.size[1]))
            if self.temp_elements:
                self.canvas.coords(self.temp_elements[0],
                                   self.w2c(new_x), self.w2c(new_y),
                                   self.w2c(new_x + self.drag_node.size[0]),
                                   self.w2c(new_y + self.drag_node.size[1]))

        elif self.dragging_zone and self.drag_zone:
            new_center_x = x - self.drag_zone_offset[0]
            new_center_y = y - self.drag_zone_offset[1]
            new_x = self.snap_to_grid(new_center_x - self.drag_zone.width / 2.0)
            new_y = self.snap_to_grid(new_center_y - self.drag_zone.height / 2.0)
            # Промт 9 №3: «упираемся» в соседние зоны вместо наложения
            new_x, new_y = self.clamp_zone_move(self.drag_zone, new_x, new_y)
            if self.temp_elements:
                self.canvas.coords(self.temp_elements[0],
                                   self.w2c(new_x), self.w2c(new_y),
                                   self.w2c(new_x + self.drag_zone.width),
                                   self.w2c(new_y + self.drag_zone.height))

        elif self.resizing_zone and self.resize_zone and self.resize_zone_start:
            start_x, start_y, zone_x, zone_y, zone_w, zone_h = self.resize_zone_start
            dx = x - start_x
            dy = y - start_y

            new_x, new_y, new_w, new_h = zone_x, zone_y, zone_w, zone_h

            corner = self.resize_zone_corner
            if corner == 'nw':
                new_x = zone_x + dx; new_y = zone_y + dy
                new_w = zone_w - dx; new_h = zone_h - dy
            elif corner == 'ne':
                new_y = zone_y + dy
                new_w = zone_w + dx; new_h = zone_h - dy
            elif corner == 'sw':
                new_x = zone_x + dx
                new_w = zone_w - dx; new_h = zone_h + dy
            elif corner == 'se':
                new_w = zone_w + dx; new_h = zone_h + dy
            elif corner == 'n':
                new_y = zone_y + dy; new_h = zone_h - dy
            elif corner == 's':
                new_h = zone_h + dy
            elif corner == 'w':
                new_x = zone_x + dx; new_w = zone_w - dx
            elif corner == 'e':
                new_w = zone_w + dx

            new_w = max(100, new_w)
            new_h = max(100, new_h)
            new_x = self.snap_to_grid(new_x)
            new_y = self.snap_to_grid(new_y)
            new_w = self.snap_size_to_grid(new_w)
            new_h = self.snap_size_to_grid(new_h)

            # В изолированном режиме меняем зону напрямую и перерисовываем
            if self.zone_edit_mode and self.zone_edit_zone is self.resize_zone:
                self.board.resize_zone(self.resize_zone.id, new_x, new_y, new_w, new_h)
                self.redraw()

    def on_canvas_release(self, event):
        x, y = self.canvas_event_world(event)

        if self.mode == "creating_zone" and self.creating_zone_start and self.creating_zone_rect:
            start_x, start_y = self.creating_zone_start
            end_x = self.snap_to_grid(x)
            end_y = self.snap_to_grid(y)
            zone_x = min(start_x, end_x)
            zone_y = min(start_y, end_y)
            zone_width = self.snap_size_to_grid(abs(end_x - start_x))
            zone_height = self.snap_size_to_grid(abs(end_y - start_y))

            self.canvas.delete(self.creating_zone_rect)
            self.creating_zone_rect = None

            if zone_width > 20 and zone_height > 20:
                # Промт 9 №3: нельзя создавать зону, накладывающуюся на другую.
                if self.board.zone_rect_overlaps_any(zone_x, zone_y, zone_width, zone_height):
                    messagebox.showerror(
                        "Наложение зон",
                        "Невозможно создать зону на этом месте — она пересекается "
                        "с уже существующей зоной TIM. Выберите свободную область."
                    )
                else:
                    dialog = ZoneCreationDialog(self.root, zone_x, zone_y, zone_width, zone_height, self.board)
                    self.root.wait_window(dialog.dialog)
                    if dialog.result:
                        self.board.add_zone(dialog.result)
                        self.redraw()
            else:
                messagebox.showwarning("Предупреждение", "Зона слишком маленькая. Минимальный размер: 20x20 пикселей.")
            self.mode = "idle"
            self.canvas.config(cursor="")
            return

        if self.dragging and self.drag_node:
            new_x = self.snap_to_grid(x - self.drag_offset[0])
            new_y = self.snap_to_grid(y - self.drag_offset[1])
            zone = self.drag_node.zone

            # Узел "Интернет" не должен пересекать границы TIM-зон
            if self.drag_node.type == "Internet":
                node_w, node_h = self.drag_node.size
                for z in self.board.zones:
                    if z.zone_type == "tim":
                        # Проверяем пересечение
                        if (new_x < z.x + z.width and new_x + node_w > z.x and
                                new_y < z.y + z.height and new_y + node_h > z.y):
                            # Выталкиваем узел за границу зоны
                            cx_node = new_x + node_w / 2
                            cy_node = new_y + node_h / 2
                            cx_zone = z.x + z.width / 2
                            cy_zone = z.y + z.height / 2
                            if abs(cx_node - cx_zone) > abs(cy_node - cy_zone):
                                if cx_node > cx_zone:
                                    new_x = z.x + z.width + 5
                                else:
                                    new_x = z.x - node_w - 5
                            else:
                                if cy_node > cy_zone:
                                    new_y = z.y + z.height + 5
                                else:
                                    new_y = z.y - node_h - 5

            if zone:
                new_x = max(zone.x, min(new_x, zone.x + zone.width - self.drag_node.size[0]))
                new_y = max(zone.y, min(new_y, zone.y + zone.height - self.drag_node.size[1]))
            if self.drag_node.move(new_x, new_y):
                self.clear_temp_elements()
                self.redraw()
            self.dragging = False
            self.drag_node = None

        elif self.dragging_zone and self.drag_zone:
            new_center_x = x - self.drag_zone_offset[0]
            new_center_y = y - self.drag_zone_offset[1]
            new_x = self.snap_to_grid(new_center_x - self.drag_zone.width / 2.0)
            new_y = self.snap_to_grid(new_center_y - self.drag_zone.height / 2.0)
            # Промт 9 №3: clamping относительно других зон
            new_x, new_y = self.clamp_zone_move(self.drag_zone, new_x, new_y)
            self.board.move_zone(self.drag_zone.id, new_x, new_y)
            self.clear_temp_elements()
            self.redraw()
            self.dragging_zone = False
            self.drag_zone = None

        elif self.resizing_zone and self.resize_zone:
            # В изолированном режиме зона уже обновлена в ходе drag —
            # здесь просто сбрасываем текущее состояние drag'а.
            self.resizing_zone = False
            self.resize_zone_corner = None
            self.resize_zone_start = None
            # Не сбрасываем self.resize_zone, если остаёмся в zone_edit_mode:
            # она ещё понадобится для следующего drag за другой уголок.
            if not self.zone_edit_mode:
                self.resize_zone = None

    def on_canvas_right_click(self, event):
        x, y = self.canvas_event_world(event)

        node = self.find_node_at(x, y)
        if node:
            self.selected_node_id = node.id
            self.redraw()
            NodeContextMenuHandler.show_menu(event, self, node)
            return

        zone = self.find_tim_zone_at(x, y)
        if zone:
            self.selected_zone_id = zone.id
            self.redraw()
            ZoneContextMenuHandler.show_menu(event, self, zone)

    def on_canvas_motion(self, event):
        x, y = self.canvas_event_world(event)

        # Изолированный режим редактирования зоны — курсор показывается
        # только над уголками редактируемой зоны
        if self.zone_edit_mode and self.zone_edit_zone is not None:
            z = self.zone_edit_zone
            corner = self.get_zone_corner_at(x, y, z)
            edge = self.get_zone_edge_at(x, y, z)
            if corner:
                self.canvas.config(cursor="sizing")
            elif edge:
                self.canvas.config(cursor="sb_v_double_arrow" if edge in ['n', 's'] else "sb_h_double_arrow")
            else:
                self.canvas.config(cursor="")
            return

        if self.mode == "creating_zone":
            self.canvas.config(cursor="cross")
            return

        if self.mode in ["create_link", "delete_link"]:
            node = self.find_node_at(x, y)
            if node:
                self.canvas.config(cursor="dot")
            else:
                self.canvas.config(cursor="")
        else:
            node = self.find_node_at(x, y)
            if node:
                self.canvas.config(cursor="fleur")
            else:
                zone = self.find_tim_zone_at(x, y)
                if zone:
                    # В обычном режиме только перемещение зон (без уголков)
                    self.canvas.config(cursor="fleur")
                else:
                    self.canvas.config(cursor="")

    def on_canvas_double_click(self, event):
        x, y = self.canvas_event_world(event)
        zone = self.find_tim_zone_at(x, y)
        if zone:
            self.edit_zone_description(zone)

    def show_temp_link_start(self, node: Node):
        x, y = node.position
        w, h = node.size
        self.clear_temp_elements()
        # Сплошная синяя обводка (промт 8 #9)
        temp_rect = self.canvas.create_rectangle(
            self.w2c(x - 2), self.w2c(y - 2),
            self.w2c(x + w + 2), self.w2c(y + h + 2),
            outline="blue", width=3)
        self.temp_elements.append(temp_rect)

    def find_node_at(self, x: float, y: float) -> Optional[Node]:
        for n in reversed(self.board.nodes):
            if n.contains_point(x, y):
                return n
        return None

    def find_tim_zone_at(self, x: float, y: float) -> Optional[Zone]:
        for z in self.board.get_tim_zones():
            if z.contains_point(x, y):
                return z
        return None

    def get_zone_corner_at(self, x: float, y: float, zone: Zone) -> Optional[str]:
        corners = {
            'nw': (zone.x, zone.y),
            'ne': (zone.x + zone.width, zone.y),
            'sw': (zone.x, zone.y + zone.height),
            'se': (zone.x + zone.width, zone.y + zone.height)
        }
        for corner_name, (cx, cy) in corners.items():
            if abs(cx - x) < 10 and abs(cy - y) < 10:
                return corner_name
        return None

    def get_zone_edge_at(self, x: float, y: float, zone: Zone) -> Optional[str]:
        tolerance = 5
        if abs(y - zone.y) < tolerance and zone.x <= x <= zone.x + zone.width:
            return 'n'
        elif abs(y - (zone.y + zone.height)) < tolerance and zone.x <= x <= zone.x + zone.width:
            return 's'
        elif abs(x - zone.x) < tolerance and zone.y <= y <= zone.y + zone.height:
            return 'w'
        elif abs(x - (zone.x + zone.width)) < tolerance and zone.y <= y <= zone.y + zone.height:
            return 'e'
        return None

    def clear_temp_elements(self):
        for element in self.temp_elements:
            self.canvas.delete(element)
        self.temp_elements.clear()

    def view_node_properties(self, node: Node):
        """Показывает диалог просмотра свойств узла (только чтение)."""
        from dialogs.properties_dialog import ViewOnlyPropertiesDialog
        ViewOnlyPropertiesDialog(self.root, node, self.board, self)

    def show_node_properties(self, node: Node):
        """Показывает диалог редактирования узла."""
        node_type_mapping = {
            "ARM": "АРМ", "Laptop": "Ноутбук", "Router": "Маршрутизатор",
            "Switch": "Коммутатор", "Server": "Сервер",
            "VirtualizationServer": "Сервер виртуализации", "Internet": "Интернет"
        }
        node_type_ru = node_type_mapping.get(node.type, "АРМ")

        dialog = NodeCreationDialog(self.root, self.board, node_type_ru, existing_node=node)
        self.root.wait_window(dialog.dialog)

        if dialog.result:
            # NodeCreationDialog в edit_mode уже корректно обновляет существующий
            # узел (включая zone/position при смене зоны — промт 9 №4).
            # Здесь остаётся только перерисовать холст.
            self.clear_icon_bounds_cache(node.id)
            self.redraw()

    def show_node_security_passport(self, node: Node):
        if not self.db:
            try:
                self.db = CVEDatabase()
            except FileNotFoundError:
                messagebox.showerror("Ошибка", "База данных CVE не найдена!")
                return
        try:
            SecurityPassportDialog(self.root, node, board=self.board)
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть паспорт: {str(e)}")

    def show_node_capec(self, node: Node):
        """Открывает окно паттернов атак CAPEC для узла."""
        from dialogs.capec_dialog import CAPECDialog
        try:
            CAPECDialog(self.root, node, board=self.board)
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть CAPEC: {str(e)}")

    def show_threat_graph(self, node: Node):
        """Открывает граф угроз узла — схема строится в браузере.

        Сначала идёт поиск уязвимостей по базам CVE и БДУ, он показан
        окном с прогрессом, затем открывается страница.
        """
        from views.threat_graph_view import show_threat_graph
        try:
            show_threat_graph(self.root, node, board=self.board)
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть граф угроз: {str(e)}")

    def open_firewall(self, node: Node = None):
        import copy as _copy
        if node is None and self.selected_node_id:
            node = self.board.find_node(self.selected_node_id)
        if node:
            try:
                if "firewall" in node.properties:
                    # Передаём диалогу КОПИЮ данных, чтобы отмена не мутировала оригинал
                    firewall_data = _copy.deepcopy(node.properties["firewall"])

                    # Менеджер правил из модели: читает и старый, и новый формат
                    # правил, политику по умолчанию и прочие настройки экрана
                    from models.firewall import FirewallManager
                    firewall_manager = FirewallManager.from_dict(firewall_data)
                    firewall_manager.node_id = firewall_manager.node_id or node.id
                    firewall_manager.firewall_enabled = bool(node.firewall_enabled)
                    had_firewall = True
                else:
                    from models.firewall import FirewallManager
                    firewall_manager = FirewallManager(node.id)
                    had_firewall = False

                dialog = FirewallDialog(self.root, node, firewall_manager)
                self.root.wait_window(dialog.dialog)

                # Применяем изменения ТОЛЬКО если пользователь нажал «Сохранить».
                # Закрытие крестиком / «Отмена» — изменения отбрасываются.
                if getattr(dialog, "saved", False):
                    node.properties["firewall"] = firewall_manager.to_dict()
                    node.firewall_enabled = firewall_manager.firewall_enabled
                    self.redraw()
                elif not had_firewall:
                    # Для нового узла, если пользователь отменил — не оставляем
                    # пустой заготовки в properties.
                    node.properties.pop("firewall", None)
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось открыть настройки файервола: {str(e)}")
        else:
            messagebox.showwarning("Предупреждение", "Выберите узел для настройки файервола!")

    def open_routing_table(self, node: Node = None):
        if node is None and self.selected_node_id:
            node = self.board.find_node(self.selected_node_id)
        if node:
            if not hasattr(node, 'routing_table'):
                node.routing_table = []
            dialog = RoutingTableDialog(self.root, node)
            self.root.wait_window(dialog.dialog)
            self.redraw()
        else:
            messagebox.showwarning("Предупреждение", "Выберите узел для просмотра таблицы маршрутизации!")

    def configure_vpn(self, node: Node):
        dialog = VPNConfigDialog(self.root, node, self.board)
        self.root.wait_window(dialog.dialog)
        if dialog.result:
            self.redraw()

    def open_vm_management(self, node: Node):
        if node.type == "VirtualizationServer":
            VMManagementDialog(self.root, node)
            self.redraw()

    def edit_zone_description(self, zone: Zone):
        PropertiesDialog(self.root, zone.name, zone, "Зона TIM")
        self.redraw()

    def start_zone_resize(self, zone: Zone):
        """Входит в изолированный режим редактирования размера зоны
        (промт 8 №8, промт 9 №2 — без тряски).

        - Отключает все управляющие кнопки слева;
        - Поверх холста появляется overlay с кнопками «Сохранить» / «Отмена»;
        - Единственное разрешённое действие — тянуть за уголки/грани зоны;
        - «Отмена» возвращает исходные размеры, «Сохранить» применяет.

        Чтобы устранить визуальную «тряску» интерфейса при входе, полный
        `redraw()` здесь НЕ вызывается. Вместо этого поверх существующей
        картинки холста добавляются оранжевый overlay (заливка зоны +
        контур + уголки) с тегом `zone_edit_ov`. Overlay с кнопками
        Save/Cancel создаётся ОДНИМ махом и помещается до того, как
        вызывается update_idletasks — так Tk показывает обе кнопки сразу.
        """
        self.zone_edit_mode = True
        self.zone_edit_zone = zone
        self.zone_edit_original = (zone.x, zone.y, zone.width, zone.height)
        self.selected_zone_id = zone.id

        # Блокируем управляющие кнопки (без визуального эффекта — их родитель
        # не меняет размер)
        for btn in self._control_buttons:
            try:
                btn.configure(state="disabled")
            except Exception:
                pass

        # Overlay с кнопками Save/Cancel — поверх холста, в правом нижнем углу.
        # Собираем ВСЕ виджеты скрытыми, place() делаем в конце одним махом,
        # чтобы не было момента «кнопка отмены есть, сохранения нет».
        self.zone_edit_overlay = tk.Frame(
            self.canvas, bg="#ffffff", bd=1, relief=tk.SOLID
        )
        title_lbl = tk.Label(
            self.zone_edit_overlay,
            text=f"Редактирование размера зоны: {zone.get_display_text()}",
            font=("Segoe UI", 10, "bold"),
            bg="#ffffff", fg="#333333",
        )
        title_lbl.pack(side=tk.TOP, padx=10, pady=(6, 2))

        btns_row = tk.Frame(self.zone_edit_overlay, bg="#ffffff")
        btns_row.pack(side=tk.BOTTOM, padx=10, pady=(2, 6))
        save_btn = tk.Button(
            btns_row, text="✔ Сохранить", command=self._zone_edit_save,
            bg="#4CAF50", fg="white", font=("Segoe UI", 10, "bold"),
            padx=10, pady=3, bd=0, activebackground="#3FA043",
        )
        save_btn.pack(side=tk.LEFT, padx=4)
        cancel_btn = tk.Button(
            btns_row, text="✕ Отмена", command=self._zone_edit_cancel,
            bg="#CD3333", fg="white", font=("Segoe UI", 10),
            padx=10, pady=3, bd=0, activebackground="#B52929",
        )
        cancel_btn.pack(side=tk.LEFT, padx=4)

        # Принудительно применяем внутренний layout overlay ДО place(),
        # чтобы Tk уже знал его размеры и показал целиком за один кадр.
        self.zone_edit_overlay.update_idletasks()

        # place() в правом нижнем углу, выше индикатора зума
        self.zone_edit_overlay.place(relx=1.0, rely=1.0, anchor="se", x=-6, y=-40)

        # Добавляем overlay на канвасе (оранжевый контур + уголки) без полного
        # redraw() — это устраняет «тряску» интерфейса.
        self._draw_zone_edit_overlay()

    def _draw_zone_edit_overlay(self) -> None:
        """Рисует поверх существующей картинки оранжевую заливку зоны,
        контур и уголки-«захваты». Все элементы с тегом `zone_edit_ov`,
        чтобы их можно было массово удалить при выходе из режима.
        """
        if not self.zone_edit_zone:
            return
        # Сначала снимаем старый overlay (если был от предыдущего кадра)
        self.canvas.delete("zone_edit_ov")

        zone = self.zone_edit_zone
        x1 = self.w2c(zone.x)
        y1 = self.w2c(zone.y)
        x2 = self.w2c(zone.x + zone.width)
        y2 = self.w2c(zone.y + zone.height)

        # Полупрозрачная заливка отсутствует в Tk Canvas — используем
        # прямоугольник с stipple, он создаёт визуальный эффект заливки.
        self.canvas.create_rectangle(
            x1, y1, x2, y2, outline="#FF9800", width=3,
            fill="#FFF8E1", stipple="gray25",
            tags=("zone_edit_ov",),
        )

        handle = 6
        for cx, cy in [(x1, y1), (x2, y1), (x1, y2), (x2, y2)]:
            self.canvas.create_rectangle(
                cx - handle, cy - handle, cx + handle, cy + handle,
                fill="#FF9800", outline="#E65100", width=2,
                tags=("zone_edit_ov",),
            )

    def _zone_edit_exit(self) -> None:
        """Выход из изолированного режима — общая очистка.

        Промт 9 №2: убран полный `redraw()` при выходе, чтобы интерфейс
        не «трясло». Вместо этого удаляется только overlay (`zone_edit_ov`),
        а уже отрендеренный контент холста остаётся на месте. Полный redraw
        выполняется только в cancel, где реально изменились размеры зоны.
        """
        was_cancelled = getattr(self, "_zone_edit_cancelled_flag", False)

        self.zone_edit_mode = False
        self.zone_edit_zone = None
        self.zone_edit_original = None
        self.resizing_zone = False
        self.resize_zone = None
        self.resize_zone_corner = None
        self.resize_zone_start = None
        self._zone_edit_cancelled_flag = False

        if self.zone_edit_overlay is not None:
            try:
                self.zone_edit_overlay.destroy()
            except Exception:
                pass
            self.zone_edit_overlay = None

        # Возвращаем кнопки в рабочее состояние
        for btn in self._control_buttons:
            try:
                btn.configure(state="normal")
            except Exception:
                pass

        self.clear_temp_elements()
        self.canvas.config(cursor="")

        # Снимаем overlay с канваса (оранжевый контур + уголки)
        self.canvas.delete("zone_edit_ov")

        # Полный redraw нужен только если отмена откатила размеры.
        # При save — канвас уже актуален (обновлялся в drag), достаточно
        # снять overlay.
        if was_cancelled:
            self.redraw()

    def _zone_edit_save(self) -> None:
        """Применить изменения и выйти из режима."""
        self._zone_edit_exit()

    def _zone_edit_cancel(self) -> None:
        """Откатить к исходным размерам и выйти из режима."""
        if self.zone_edit_zone is not None and self.zone_edit_original is not None:
            zone = self.zone_edit_zone
            ox, oy, ow, oh = self.zone_edit_original
            # Используем board.resize_zone для корректности проверок
            self.board.resize_zone(zone.id, ox, oy, ow, oh)
        self._zone_edit_cancelled_flag = True
        self._zone_edit_exit()

    def delete_node(self, node: Node):
        if messagebox.askyesno("Удаление узла", f"Удалить узел '{node.name}'?"):
            self.board.remove_node(node.id)
            if self.selected_node_id == node.id:
                self.selected_node_id = None
            self.redraw()

    def delete_zone(self, zone: Zone):
        if messagebox.askyesno("Удаление зоны", f"Удалить зону '{zone.name}' и все узлы внутри нее?"):
            self.board.remove_zone(zone.id)
            if self.selected_zone_id == zone.id:
                self.selected_zone_id = None
            self.redraw()

    def delete_selected(self):
        if self.selected_node_id:
            node = self.board.find_node(self.selected_node_id)
            if node:
                self.delete_node(node)
        elif self.selected_zone_id:
            zone = next((z for z in self.board.zones if z.id == self.selected_zone_id), None)
            if zone:
                self.delete_zone(zone)
        else:
            messagebox.showinfo("Информация", "Сначала выберите узел или зону для удаления.")

    def duplicate_node(self, node):
        """Дублирует узел с той же конфигурацией, но новым ID и именем.

        Копия получает новые id портов (правила экрана, привязанные к порту,
        переназначаются на порты копии), свободные IP в тех же подсетях,
        новые MAC (индивидуальные, локально администрируемые), свободный
        туннельный адрес VPN. Таблица маршрутизации, ВМ и число физических
        портов копируются; соединения портов — нет.
        """
        import copy
        import re
        import uuid as _uuid
        from models.node import Node
        from utils.generators import uid
        from config.presets import assign_free_addresses, free_tunnel_address

        # Генерируем новое имя с инкрементом номера
        base_name = node.name
        # Убираем trailing число: "АРМ-Офис" → "АРМ-Офис", "АРМ2" → "АРМ"
        m = re.match(r'^(.*?)(\d+)$', base_name)
        if m:
            prefix, num = m.group(1), int(m.group(2))
        else:
            prefix, num = base_name + " ", 1

        # Ищем следующий свободный номер
        existing_names = {n.name for n in self.board.nodes}
        while True:
            num += 1
            new_name = f"{prefix}{num}"
            if new_name not in existing_names:
                break

        # Смещение позиции
        ox, oy = node.position
        new_pos = (ox + 80, oy + 80)

        new_node = Node(
            id=uid(),
            type=node.type,
            name=new_name,
            zone=node.zone,
            position=new_pos,
            size=node.size,
        )

        # Копируем конфигурацию
        new_node.properties = copy.deepcopy(node.properties)
        # Убираем кеш паспорта — у нового узла свой
        new_node.properties.pop("security_passport_cache", None)

        # Порты: новые id, соединения сброшены
        port_id_map = {}
        new_node.ports = copy.deepcopy(node.ports)
        for p in new_node.ports:
            old_id = p.get("port_id", "")
            new_id = f"{p.get('port_type', 'port')}_{p.get('port_number', 1)}_{_uuid.uuid4().hex[:8]}"
            port_id_map[old_id] = new_id
            p["port_id"] = new_id
            p["connected_to"] = None
            p["connected_port"] = None
            if p.get("port_type") == "wifi":
                p["connected_to_ap"] = None
                p["connected_clients"] = []
        # IP — свободные в той же подсети, MAC — новые
        old_ips = [p.get("ip_address", "") for p in node.ports]
        no_room = assign_free_addresses(new_node.ports, self.board, force_new_mac=True)
        ip_map = {old: p.get("ip_address", "") for old, p in zip(old_ips, new_node.ports) if old}

        # Межсетевой экран: правила с интерфейсом — на порты копии
        fw = new_node.properties.get("firewall")
        if isinstance(fw, dict):
            fw["node_id"] = new_node.id
            for rule in fw.get("rules", []) or []:
                if isinstance(rule, dict):
                    rule["id"] = uid()
                    iface = rule.get("interface")
                    if iface in port_id_map:
                        rule["interface"] = port_id_map[iface]
        new_node.firewall_enabled = node.firewall_enabled

        # Маршруты, ВМ, физические порты сервера виртуализации
        new_node.routing_table = copy.deepcopy(node.routing_table or [])
        new_node.virtual_machines = []
        for vm in node.virtual_machines or []:
            vm2 = copy.deepcopy(vm)
            if isinstance(vm2, dict):
                vm2["vm_id"] = uid()
            new_node.virtual_machines.append(vm2)
        new_node.physical_port_count = node.physical_port_count

        # VPN
        new_node.vpn_client_enabled = node.vpn_client_enabled
        new_node.vpn_client_server_ip = node.vpn_client_server_ip
        new_node.vpn_client_port = node.vpn_client_port
        new_node.vpn_client_peer_id = node.vpn_client_peer_id
        new_node.vpn_client_peer_ip = node.vpn_client_peer_ip
        new_node.vpn_client_remote_network = node.vpn_client_remote_network
        new_node.vpn_client_remote_mask = node.vpn_client_remote_mask
        new_node.vpn_client_protocol = node.vpn_client_protocol
        new_node.vpn_client_tunnel_ip = (
            free_tunnel_address(node.vpn_client_tunnel_ip, self.board, force=True)
            if node.vpn_client_tunnel_ip else "")
        new_node.vpn_server_enabled = node.vpn_server_enabled
        new_node.vpn_server_tunnel_ips = [
            free_tunnel_address(t, self.board, force=True) for t in (node.vpn_server_tunnel_ips or [])]
        new_node.vpn_server_clients = []
        new_node.vpn_server_real_ip = ip_map.get(node.vpn_server_real_ip, node.vpn_server_real_ip)
        new_node.vpn_server_remote_network = node.vpn_server_remote_network
        new_node.vpn_server_remote_mask = node.vpn_server_remote_mask
        new_node.vpn_server_port = node.vpn_server_port
        new_node.vpn_server_protocol = node.vpn_server_protocol

        self.board.add_node(new_node)
        self.redraw()
        if no_room:
            messagebox.showinfo(
                "Дублирование узла",
                "В подсети не осталось свободных адресов для портов: "
                + ", ".join(no_room) + ".\nIP этих портов у копии оставлен пустым.")

    def clear_all(self):
        if messagebox.askyesno("Очистка всего", "Вы уверены, что хотите удалить все зоны, узлы и соединения?"):
            self.board.zones.clear()
            self.board.nodes.clear()
            self.board.links.clear()
            self.selected_node_id = None
            self.selected_zone_id = None
            self.clear_temp_elements()
            self.board.create_free_zone()
            self.redraw()

    # ====================================================================
    # Сохранение / загрузка топологии
    # ====================================================================

    _RECENT_FILE = os.path.join("config", "recent_topologies.json")
    _SCHEMES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "schemes")

    def save_topology(self):
        """Сохраняет текущую топологию в JSON-файл."""
        from tkinter import filedialog
        import json

        os.makedirs(self._SCHEMES_DIR, exist_ok=True)

        filepath = filedialog.asksaveasfilename(
            title="Сохранить схему",
            initialdir=self._SCHEMES_DIR,
            defaultextension=".json",
            filetypes=[("Файлы топологии", "*.json"), ("Все файлы", "*.*")],
        )
        if not filepath:
            return

        try:
            data = self.board.to_dict()
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            self._add_recent(filepath)
            messagebox.showinfo("Сохранение", f"Схема сохранена:\n{filepath}")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось сохранить:\n{e}")

    def load_topology(self):
        """Открывает топологию из JSON-файла или из списка недавних."""
        from utils.theme import color, style_dialog
        import glob as _glob

        recent = self._get_recent()

        # Файлы из папки schemes/
        os.makedirs(self._SCHEMES_DIR, exist_ok=True)
        scheme_files = sorted(
            _glob.glob(os.path.join(self._SCHEMES_DIR, "*.json")),
            key=os.path.getmtime, reverse=True
        )

        dlg = ctk.CTkToplevel(self.root)
        dlg.title("Открыть схему")
        dlg.resizable(True, True)
        dlg.minsize(600, 400)
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.configure(fg_color=color("dialog_bg"))

        main = ctk.CTkFrame(dlg, fg_color="transparent")
        main.pack(fill=tk.BOTH, expand=True, padx=24, pady=20)

        # --- Кнопки внизу (пакуем ПЕРВЫМИ — они всегда видны) ---
        bottom = ctk.CTkFrame(main, fg_color="transparent")
        bottom.pack(side=tk.BOTTOM, fill=tk.X)

        ctk.CTkFrame(bottom, fg_color=color("divider"), height=1).pack(
            fill=tk.X, pady=(0, 12))

        btn_row = ctk.CTkFrame(bottom, fg_color="transparent")
        btn_row.pack(fill=tk.X)

        ctk.CTkButton(
            btn_row, text="📂  Выбрать файл...",
            command=lambda: (dlg.destroy(), self._load_from_file()),
            fg_color=color("primary"), hover_color=color("primary_hover"),
            text_color="#FFFFFF", height=36, corner_radius=8,
            font=("Segoe UI", 13)
        ).pack(side=tk.LEFT)

        ctk.CTkButton(
            btn_row, text="Отмена",
            command=dlg.destroy,
            fg_color=color("ghost_bg"), hover_color=color("ghost_hover"),
            text_color=color("text_primary"), height=36, corner_radius=8,
            font=("Segoe UI", 13)
        ).pack(side=tk.RIGHT)

        # --- Заголовок ---
        ctk.CTkLabel(main, text="Открыть схему",
                      font=("Segoe UI", 16, "bold"),
                      text_color=color("text_primary"),
                      anchor="w").pack(fill=tk.X, pady=(0, 16))

        # --- Скроллируемый контейнер (заполняет оставшееся пространство) ---
        scroll = ctk.CTkScrollableFrame(main, fg_color="transparent")
        scroll.pack(fill=tk.BOTH, expand=True, pady=(0, 4))

        card_count = 0

        def _make_file_card(parent, path):
            """Создаёт карточку файла."""
            short = os.path.basename(path)
            folder = os.path.dirname(path)
            btn_frame = ctk.CTkFrame(parent, fg_color=color("card_bg"),
                                      corner_radius=8, border_width=1,
                                      border_color=color("card_border"))
            btn_frame.pack(fill=tk.X, pady=2)

            inner = ctk.CTkFrame(btn_frame, fg_color="transparent")
            inner.pack(fill=tk.X, padx=12, pady=8)

            ctk.CTkLabel(inner, text=f"📄  {short}",
                          font=("Segoe UI", 13),
                          text_color=color("text_primary"),
                          anchor="w").pack(fill=tk.X)
            ctk.CTkLabel(inner, text=folder,
                          font=("Segoe UI", 10),
                          text_color=color("text_muted"),
                          anchor="w").pack(fill=tk.X)

            btn_frame.bind("<Enter>", lambda e, f=btn_frame: f.configure(
                fg_color=color("card_selected"), border_color=color("card_sel_brd")))
            btn_frame.bind("<Leave>", lambda e, f=btn_frame: f.configure(
                fg_color=color("card_bg"), border_color=color("card_border")))

            def _on_click(e, p=path, d=dlg):
                d.destroy()
                self._load_from_path(p)

            for widget in (btn_frame, inner, *inner.winfo_children()):
                widget.bind("<Button-1>", _on_click)
                widget.configure(cursor="hand2")

        # Сохранённые схемы из папки schemes/
        if not scheme_files:
            ctk.CTkLabel(scroll, text="Папка schemes/ пуста",
                          font=("Segoe UI", 12),
                          text_color=color("text_muted"),
                          anchor="w").pack(fill=tk.X, pady=(8, 8))
        if scheme_files:
            ctk.CTkLabel(scroll, text="📁  Сохранённые схемы",
                          font=("Segoe UI", 12),
                          text_color=color("text_secondary"),
                          anchor="w").pack(fill=tk.X, pady=(0, 8))
            for path in scheme_files:
                _make_file_card(scroll, path)
                card_count += 1

        # Недавние (только существующие и не из schemes/)
        scheme_abs = {os.path.abspath(p) for p in scheme_files}
        recent_extra = [p for p in recent
                        if os.path.exists(p) and os.path.abspath(p) not in scheme_abs]
        if recent_extra:
            ctk.CTkLabel(scroll, text="🕐  Недавние",
                          font=("Segoe UI", 12),
                          text_color=color("text_secondary"),
                          anchor="w").pack(fill=tk.X, pady=(12, 8))
            for path in recent_extra:
                _make_file_card(scroll, path)
                card_count += 1

        dlg_height = min(550, max(280, 220 + card_count * 58))
        style_dialog(dlg, width=460, height=dlg_height)

    def _load_from_file(self):
        from tkinter import filedialog
        os.makedirs(self._SCHEMES_DIR, exist_ok=True)
        filepath = filedialog.askopenfilename(
            title="Открыть схему",
            initialdir=self._SCHEMES_DIR,
            filetypes=[("Файлы топологии", "*.json"), ("Все файлы", "*.*")],
        )
        if filepath:
            self._load_from_path(filepath)

    def _load_from_path(self, filepath):
        import json
        if not os.path.exists(filepath):
            messagebox.showerror("Ошибка", f"Файл не найден:\n{filepath}")
            return
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.board.load_from_dict(data)
            # Кеш паспорта старого формата хранил сырые выборки CVE
            # (мегабайты на узел) — ужимаем его до отобранных записей
            try:
                from database.vuln_lookup import compact_passport_cache
                for node in self.board.nodes:
                    compact_passport_cache(node)
            except Exception as exc:      # noqa: BLE001 — схема важнее кеша
                print(f"Кеш паспорта не ужат: {exc}")
            self._add_recent(filepath)
            self.selected_node_id = None
            self.selected_zone_id = None
            self.redraw()
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось загрузить:\n{e}")

    def _get_recent(self):
        import json
        try:
            with open(self._RECENT_FILE, "r", encoding="utf-8") as f:
                paths = json.load(f)
            # Убираем несуществующие файлы
            existing = [p for p in paths if os.path.exists(p)]
            if len(existing) != len(paths):
                self._save_recent(existing)
            return existing
        except Exception:
            return []

    def _save_recent(self, recent):
        import json
        os.makedirs(os.path.dirname(self._RECENT_FILE), exist_ok=True)
        try:
            with open(self._RECENT_FILE, "w", encoding="utf-8") as f:
                json.dump(recent, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _add_recent(self, filepath):
        recent = self._get_recent()
        filepath = os.path.abspath(filepath)
        if filepath in recent:
            recent.remove(filepath)
        recent.insert(0, filepath)
        recent = recent[:10]
        self._save_recent(recent)

    def build_test_topology(self):
        """Создаёт тестовую топологию: Интернет → Маршрутизатор → [АРМ1, АРМ2, Сервер]."""
        if self.board.nodes:
            if not messagebox.askyesno(
                "Тестовая схема",
                "На схеме уже есть элементы. Очистить и создать тестовую топологию?"
            ):
                return
            self.board.zones.clear()
            self.board.nodes.clear()
            self.board.links.clear()
            self.board.create_free_zone()

        from models.zone import Zone
        from models.node import Node
        from config.presets import (
            PRESET_INTERNET, PRESET_ROUTER,
            PRESET_ARM_OFFICE, PRESET_ARM_DEVELOPER, PRESET_SERVER,
            apply_preset,
        )
        from utils.generators import uid

        # --- Зоны ---
        free_zone = next(z for z in self.board.zones if z.zone_type == "free")
        tim_zone = Zone(
            id=uid(), name="",
            x=500, y=100, width=1100, height=700,
            zone_type="tim", zone_subtype="ТИМ1 - ЛВС", zone_number=1,
            description="",
        )
        self.board.add_zone(tim_zone)

        # --- Узлы ---
        internet = Node(id=uid(), type="Internet", name="Интернет",
                        zone=free_zone, position=(150, 350))
        apply_preset(internet, PRESET_INTERNET)

        router = Node(id=uid(), type="Router", name="Маршрутизатор",
                      zone=tim_zone, position=(580, 350))
        apply_preset(router, PRESET_ROUTER)

        arm1 = Node(id=uid(), type="ARM", name="АРМ-Офис",
                    zone=tim_zone, position=(900, 150))
        apply_preset(arm1, PRESET_ARM_OFFICE)

        arm2 = Node(id=uid(), type="ARM", name="АРМ-Разработчик",
                    zone=tim_zone, position=(900, 400))
        apply_preset(arm2, PRESET_ARM_DEVELOPER)

        server = Node(id=uid(), type="Server", name="Сервер",
                      zone=tim_zone, position=(900, 650))
        apply_preset(server, PRESET_SERVER)

        for n in [internet, router, arm1, arm2, server]:
            self.board.add_node(n)

        # --- Связи (каждая использует свободный ethernet-порт) ---
        used_ports = set()  # (node_id, port_id)

        def next_eth_port(node):
            for p in node.ports:
                key = (node.id, p["port_id"])
                if p.get("port_type") == "ethernet" and key not in used_ports:
                    return p["port_id"]
            return None

        pairs = [
            (internet, router),
            (router, arm1),
            (router, arm2),
            (router, server),
        ]
        for a, b in pairs:
            pa = next_eth_port(a)
            pb = next_eth_port(b)
            if pa and pb:
                used_ports.add((a.id, pa))
                used_ports.add((b.id, pb))
                self.board.add_link(a.id, b.id, {
                    "type": "p2p",
                    "port_a": pa,
                    "port_b": pb,
                    "link_type": "ethernet",
                })

        self.selected_node_id = None
        self.selected_zone_id = None
        self.redraw()

    def build_complex_test_topology(self):
        """Сложная тестовая схема: три ЛВС, ЦОД, ДМЗ, удалённые сотрудники.

        Состав и адресация — в config/complex_scheme.py. Та же схема лежит
        файлом в папке schemes/ («Сложная тестовая схема (3 ЛВС).json»).
        """
        has_content = bool(self.board.nodes) or any(
            z.zone_type == "tim" for z in self.board.zones)
        if has_content and not messagebox.askyesno(
                "Сложная тестовая схема",
                "На схеме уже есть элементы. Очистить и создать сложную тестовую схему "
                "(3 ЛВС, ЦОД, ДМЗ, удалённые сотрудники)?"):
            return
        self.board.zones.clear()
        self.board.nodes.clear()
        self.board.links.clear()
        self.board.create_free_zone()

        from config.complex_scheme import build_complex_scheme
        build_complex_scheme(self.board)

        self.selected_node_id = None
        self.selected_zone_id = None
        self._zoom_to_fit_board()
        self.redraw()

    def _zoom_to_fit_board(self) -> None:
        """Подбирает зум, при котором все зоны и узлы схемы видны целиком."""
        canvas = getattr(self, "canvas", None)
        if canvas is None:
            return
        right = bottom = 0.0
        for z in self.board.zones:
            if z.zone_type == "tim":
                right = max(right, z.x + z.width)
                bottom = max(bottom, z.y + z.height)
        for n in self.board.nodes:
            right = max(right, n.position[0] + n.size[0])
            bottom = max(bottom, n.position[1] + n.size[1])
        if right <= 0 or bottom <= 0:
            return
        try:
            canvas.update_idletasks()
            width = max(1, canvas.winfo_width())
            height = max(1, canvas.winfo_height())
        except Exception:      # noqa: BLE001 — окно ещё не показано
            return
        fit = min(width / (right + 10), height / (bottom + 10))
        level = max([z for z in self.ZOOM_LEVELS if z <= fit] or [self.ZOOM_LEVELS[0]])
        self._set_zoom(level)
        try:
            canvas.xview_moveto(0.0)
            canvas.yview_moveto(0.0)
        except Exception:      # noqa: BLE001
            pass

    def get_node_type_russian(self, node_type_en: str) -> str:
        return NODE_TYPE_RUSSIAN.get(node_type_en, node_type_en)

    def redraw(self):
        from utils import theme

        self.canvas.delete("all")

        z_scale = self.zoom

        # --- Фоновая сетка (клеточки на всё полотно) ---
        grid_step = 30
        grid_color = theme.c("divider")
        total_w = self.WORLD_WIDTH
        total_h = self.WORLD_HEIGHT
        step_px = max(4, grid_step * z_scale)
        if step_px >= 6:
            pw = int(total_w * z_scale)
            ph = int(total_h * z_scale)
            for gx in range(0, int(pw / step_px) + 2):
                px = gx * step_px
                self.canvas.create_line(px, 0, px, ph, fill=grid_color, width=1)
            for gy in range(0, int(ph / step_px) + 2):
                py = gy * step_px
                self.canvas.create_line(0, py, pw, py, fill=grid_color, width=1)

        # Актуальные цвета под текущую тему (важно — пересчитывается на
        # каждом redraw, чтобы переключение темы применилось немедленно).
        zone_fill = theme.c("surface_alt")
        zone_outline = theme.c("card_sel_brd")
        text_primary = theme.c("text_primary")
        text_secondary = theme.c("text_secondary")
        node_label_color = theme.c("text_primary")

        # Рисуем зоны TIM (подсветка edit-режима добавляется отдельным
        # overlay через _draw_zone_edit_overlay, чтобы избежать «тряски»).
        for z in self.board.get_tim_zones():
            wx1, wy1, wx2, wy2 = z.to_canvas()
            x1, y1, x2, y2 = self.w2c(wx1), self.w2c(wy1), self.w2c(wx2), self.w2c(wy2)
            self.canvas.create_rectangle(x1, y1, x2, y2, outline=zone_outline,
                                          fill=zone_fill, width=2)

            # Клеточки внутри зоны
            if step_px >= 6:
                for gx in range(int(x1 / step_px), int(x2 / step_px) + 1):
                    px = gx * step_px
                    if x1 < px < x2:
                        self.canvas.create_line(px, y1, px, y2, fill=grid_color, width=1)
                for gy in range(int(y1 / step_px), int(y2 / step_px) + 1):
                    py = gy * step_px
                    if y1 < py < y2:
                        self.canvas.create_line(x1, py, x2, py, fill=grid_color, width=1)

            # Названия зон в мировых размерах (пропорционально самой зоне)
            main_text = z.get_display_text()
            base_title = max(10, min(14, int(round(z.height * 0.05))))
            base_sub = max(8, min(12, int(round(z.height * 0.035))))
            base_desc = max(7, min(10, int(round(z.height * 0.028))))

            # Строки заголовка: тип и номер зоны, название, описание.
            # Расстояние между строками — не меньше высоты самих строк:
            # при мелком зуме шрифт не уменьшается меньше 6 пт, и строки,
            # разнесённые только по «мировым» координатам, наезжали друг на друга
            lines = [(main_text, self.font_scaled(base_title, "bold"), text_primary, base_title)]
            if z.name:
                lines.append((z.name, self.font_scaled(base_sub), text_primary, base_sub))
            if z.description:
                lines.append((z.description, self.font_scaled(base_desc), text_secondary, base_desc))
            y_center = y1 + (15 + base_title / 2) * z_scale
            prev_half = None
            prev_base = None
            for text, font, fill, base in lines:
                half = self._text_linespace(font) / 2
                if prev_half is not None:
                    y_center += max((prev_base + 4) * z_scale, prev_half + half + 1)
                else:
                    y_center = max(y_center, y1 + 3 + half)
                self.canvas.create_text((x1 + x2) / 2, y_center, text=text, fill=fill,
                                        font=font, anchor="center")
                prev_half, prev_base = half, base

        # Рисуем соединения
        # Подсчитываем количество линий на каждой стороне каждого узла для разведения
        side_counts = {}  # (node_id, side) -> list of link ids
        for l in self.board.links:
            a_bounds = self.get_icon_bounds(l.a)
            b_bounds = self.get_icon_bounds(l.b)
            cx_a = a_bounds[0] + a_bounds[2] / 2
            cy_a = a_bounds[1] + a_bounds[3] / 2
            cx_b = b_bounds[0] + b_bounds[2] / 2
            cy_b = b_bounds[1] + b_bounds[3] / 2
            ddx = cx_b - cx_a
            ddy = cy_b - cy_a
            if abs(ddx) > abs(ddy):
                a_side = "right" if ddx > 0 else "left"
            else:
                a_side = "bottom" if ddy > 0 else "top"
            key_a = (l.a.id, a_side)
            side_counts.setdefault(key_a, []).append(l.id)

        for l in self.board.links:
            try:
                # Определяем индекс этой линии на стороне узла A
                a_bounds = self.get_icon_bounds(l.a)
                b_bounds = self.get_icon_bounds(l.b)
                cx_a = a_bounds[0] + a_bounds[2] / 2
                cy_a = a_bounds[1] + a_bounds[3] / 2
                cx_b = b_bounds[0] + b_bounds[2] / 2
                cy_b = b_bounds[1] + b_bounds[3] / 2
                ddx = cx_b - cx_a
                ddy = cy_b - cy_a
                if abs(ddx) > abs(ddy):
                    a_side = "right" if ddx > 0 else "left"
                else:
                    a_side = "bottom" if ddy > 0 else "top"
                key_a = (l.a.id, a_side)
                links_on_side = side_counts.get(key_a, [l.id])
                link_idx = links_on_side.index(l.id) if l.id in links_on_side else 0
                total = len(links_on_side)

                points_data = l.get_bezier_coords(self, link_idx, total)
                all_points = points_data[:-6]
                line_points = [(all_points[i], all_points[i + 1]) for i in range(0, len(all_points), 2)]

                # Единый стиль для всех соединений (без стрелок — трафик двунаправленный)
                line_color = "#4CAF50"
                line_width = max(1, int(round(2 * z_scale)))

                for i in range(len(line_points) - 1):
                    self.canvas.create_line(
                        self.w2c(line_points[i][0]), self.w2c(line_points[i][1]),
                        self.w2c(line_points[i + 1][0]), self.w2c(line_points[i + 1][1]),
                        fill=line_color, width=line_width)
            except Exception as e:
                print(f"Ошибка отрисовки соединения: {e}")

        # Рисуем узлы
        self._icon_refs = []  # сбрасываем кеш ImageTk, чтобы они пересоздавались под текущий зум
        for n in self.board.nodes:
            wx, wy = n.position
            ww, wh = n.size
            # Экранные координаты/размер = мировые × зум
            x = self.w2c(wx)
            y = self.w2c(wy)
            w = ww * z_scale
            h = wh * z_scale
            # Обводка fallback-прямоугольников без выделения selected (это убрано)
            outline_color = "black"
            outline_width = 2

            icon = self.NODE_ICONS.get(n.type)
            if icon:
                try:
                    img = icon.copy()
                    img = img.resize((max(1, int(w)), max(1, int(h))), Image.Resampling.LANCZOS)
                    icon_tk = ImageTk.PhotoImage(img)
                    self._icon_refs.append(icon_tk)
                    self.canvas.create_image(x + w / 2, y + h / 2, image=icon_tk)
                    # Красная пунктирная обводка для selected убрана по требованию (промт 8 #9).
                except Exception:
                    color = self.NODE_COLORS.get(n.type, "#999999")
                    self.canvas.create_rectangle(x, y, x + w, y + h, fill=color, outline=outline_color,
                                                 width=outline_width)
            else:
                color = self.NODE_COLORS.get(n.type, "#999999")
                self.canvas.create_rectangle(x, y, x + w, y + h, fill=color, outline=outline_color, width=outline_width)

            self.canvas.create_text(x + w / 2, y + h + 5 * z_scale, text=n.name, anchor="n",
                                    fill=node_label_color, font=self.font_scaled(9))

            # Индикаторы статуса
            led_x = x + w - 8 * z_scale
            led_y = y + 8 * z_scale
            led_radius = max(2, int(round(5 * z_scale)))

            if n.vpn_client_enabled or n.vpn_server_enabled:
                self.canvas.create_oval(led_x - led_radius, led_y - led_radius, led_x + led_radius, led_y + led_radius,
                                        fill="#4CAF50", outline="#2E7D32", width=1)
                led_x -= 14 * z_scale

            if n.firewall_enabled:
                self.canvas.create_oval(led_x - led_radius, led_y - led_radius, led_x + led_radius, led_y + led_radius,
                                        fill="#F44336", outline="#B71C1C", width=1)

        # После полного redraw восстанавливаем overlay редактируемой зоны.
        # (Он не рисуется внутри цикла зон — это отдельный слой с тегом.)
        if self.zone_edit_mode and self.zone_edit_zone is not None:
            self._draw_zone_edit_overlay()

        # Намеренно НЕ вызываем canvas.update() здесь — форсированный flush
        # при каждом redraw приводил к «ghost frame» при zoom. Обновление
        # выполнит Tk сам на ближайшем idle-tick.