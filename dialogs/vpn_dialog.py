"""
Модуль диалога настройки VPN

Содержит класс VPNConfigDialog для настройки VPN-клиента и VPN-сервера на узле.
"""

import tkinter as tk
from tkinter import messagebox
import customtkinter as ctk
from typing import Optional, List, Dict, Any

from models.node import Node
from models.zone import Board
from utils.validators import validate_ip, validate_mask
from utils.theme import center_window


# Список поддерживаемых VPN-протоколов.
# Порядок задаёт приоритет в выпадающем списке: современные сверху,
# устаревшие с пометкой помечены ниже (их по-прежнему встречают в дикой
# природе, но использовать не рекомендуется).
VPN_PROTOCOLS = [
    "WireGuard",               # современный, самый быстрый, рекомендован по умолчанию
    "OpenVPN (UDP)",           # проверенный стандарт, AES-256
    "OpenVPN (TCP)",           # то же, но по TCP — обходит некоторые фильтры
    "IKEv2/IPSec",             # надёжен на мобильных (роуминг)
    "IPSec",                   # самостоятельный IPSec (site-to-site)
    "SSTP",                    # tunнелирование по TLS (Microsoft)
    "L2TP/IPSec (устарел)",    # устаревший, только с IPsec
    "PPTP (небезопасен)",      # морально устарел, небезопасен
    "SoftEther",               # мультипротокольная платформа
    "GRE",                     # site-to-site инкапсуляция
]

VPN_DEFAULT_PROTOCOL = "WireGuard"


class VPNConfigDialog:
    """Диалог настройки VPN на узле (клиент и сервер)."""

    def __init__(self, parent, node: Node, board: Board):
        self.parent = parent
        self.node = node
        self.board = board
        self.result = None

        # Создаём окно (горизонтальная раскладка блоков: шире, ниже)
        self.dialog = ctk.CTkToplevel(parent)
        self.dialog.title(f"Настройка VPN на узле: {node.name}")
        self.dialog.geometry("1100x640")
        self.dialog.resizable(True, True)
        self.dialog.transient(parent)
        # grab_set убран

        self.create_widgets()
        self.center_window()

        # Загружаем существующие настройки
        self.load_existing_settings()

    def center_window(self):
        self.dialog.update_idletasks()
        # Get the geometry size that was set
        geo = self.dialog.geometry()
        # Parse "WxH+X+Y" or "WxH"
        size_part = geo.split('+')[0]
        if 'x' in size_part:
            width = int(size_part.split('x')[0])
            height = int(size_part.split('x')[1])
        else:
            width = self.dialog.winfo_reqwidth()
            height = self.dialog.winfo_reqheight()
        center_window(self.dialog, width, height)

    def create_widgets(self):
        """Создаёт основной интерфейс диалога (промт-стиль2 — тёмная палитра)."""
        from utils.theme import color

        from utils.theme import color
        dialog_bg = color("dialog_bg")
        card_bg = color("card_bg")

        self.dialog.configure(fg_color=dialog_bg)

        main_frame = ctk.CTkFrame(self.dialog, fg_color="transparent")
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Заголовок
        ctk.CTkLabel(
            main_frame,
            text=f"Настройка VPN на {self.node.name}",
            font=("Segoe UI", 18, "bold")
        ).pack(pady=(0, 20))

        # Горизонтальная раскладка блоков
        blocks_row = ctk.CTkFrame(main_frame, fg_color="transparent")
        blocks_row.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
        blocks_row.grid_columnconfigure(0, weight=1, uniform="vpn")
        blocks_row.grid_columnconfigure(1, weight=1, uniform="vpn")
        blocks_row.grid_rowconfigure(0, weight=1)

        # ===== БЛОК КЛИЕНТА (слева) =====
        client_frame = ctk.CTkFrame(blocks_row, fg_color=card_bg, border_width=2,
                                     border_color="#42A5F5", corner_radius=10)
        client_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        # Цветная полоска-заголовок
        # Синяя полоска убрана по запросу пользователя

        client_header = ctk.CTkFrame(client_frame, fg_color="transparent")
        client_header.pack(fill=tk.X, padx=15, pady=(10, 10))

        ctk.CTkLabel(
            client_header,
            text="VPN-Клиент",
            font=("Segoe UI", 16, "bold"),
            text_color="#1565C0"
        ).pack(side=tk.LEFT)

        self.client_enabled_var = tk.BooleanVar(value=self.node.vpn_client_enabled)
        self.client_switch = ctk.CTkSwitch(
            client_header,
            text="Включен" if self.client_enabled_var.get() else "Выключен",
            variable=self.client_enabled_var,
            command=self.on_client_toggle,
            font=("Segoe UI", 12)
        )
        self.client_switch.pack(side=tk.RIGHT)

        # Контейнер для настроек клиента
        self.client_settings = ctk.CTkFrame(client_frame, fg_color="transparent")
        self.client_settings.pack(fill=tk.BOTH, expand=True, padx=15, pady=(0, 10))

        self.create_client_settings(self.client_settings)

        # ===== БЛОК СЕРВЕРА (справа) =====
        server_frame = ctk.CTkFrame(blocks_row, fg_color=card_bg, border_width=2,
                                     border_color="#66BB6A", corner_radius=10)
        server_frame.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

        # Цветная полоска-заголовок
        # Зелёная полоска убрана по запросу пользователя

        server_header = ctk.CTkFrame(server_frame, fg_color="transparent")
        server_header.pack(fill=tk.X, padx=15, pady=(10, 10))

        ctk.CTkLabel(
            server_header,
            text="VPN-Сервер",
            font=("Segoe UI", 16, "bold"),
            text_color="#2E7D32"
        ).pack(side=tk.LEFT)

        self.server_enabled_var = tk.BooleanVar(value=self.node.vpn_server_enabled)
        self.server_switch = ctk.CTkSwitch(
            server_header,
            text="Включен" if self.server_enabled_var.get() else "Выключен",
            variable=self.server_enabled_var,
            command=self.on_server_toggle,
            font=("Segoe UI", 12)
        )
        self.server_switch.pack(side=tk.RIGHT)

        # Контейнер для настроек сервера
        self.server_settings = ctk.CTkFrame(server_frame, fg_color="transparent")
        self.server_settings.pack(fill=tk.BOTH, expand=True, padx=15, pady=(0, 10))

        self.create_server_settings(self.server_settings)

        # ===== КНОПКИ =====
        btn_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        btn_frame.pack(fill=tk.X, pady=(10, 0))

        # Промт 8 №1: кнопка автозаполнения тестовыми данными (слева).
        ctk.CTkButton(
            btn_frame, text="🧪 Тестовые данные",
            command=self.fill_test_data, fg_color="#6A5ACD",
            hover_color="#5A4ABE",
            width=160, height=38, font=("Segoe UI", 12, "bold")
        ).pack(side=tk.LEFT, padx=5)

        ctk.CTkButton(
            btn_frame, text="✔ Сохранить",
            command=self.save_vpn, fg_color="#4CAF50",
            width=120, height=38, font=("Segoe UI", 13, "bold")
        ).pack(side=tk.RIGHT, padx=5)

        ctk.CTkButton(
            btn_frame, text="✕ Отмена",
            command=self.dialog.destroy, fg_color="#CD3333",
            width=100, height=38, font=("Segoe UI", 13)
        ).pack(side=tk.RIGHT, padx=5)

        # Устанавливаем состояние настроек
        self.on_client_toggle()
        self.on_server_toggle()

    def create_client_settings(self, parent):
        """Создаёт настройки для VPN-клиента."""
        # Протокол
        protocol_frame = ctk.CTkFrame(parent, fg_color="transparent")
        protocol_frame.pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(
            protocol_frame,
            text="VPN-протокол:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        current_client_protocol = getattr(self.node, "vpn_client_protocol", VPN_DEFAULT_PROTOCOL) or VPN_DEFAULT_PROTOCOL
        self.client_protocol_var = tk.StringVar(value=current_client_protocol)
        self.client_protocol_combo = ctk.CTkComboBox(
            protocol_frame,
            values=VPN_PROTOCOLS,
            variable=self.client_protocol_var,
            state="readonly",
            width=260
        )
        self.client_protocol_combo.pack(anchor=tk.W, pady=5)

        # VPN IP сервера (куда подключаемся)
        server_ip_frame = ctk.CTkFrame(parent, fg_color="transparent")
        server_ip_frame.pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(
            server_ip_frame,
            text="VPN IP сервера:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        self.client_server_ip = ctk.CTkEntry(
            server_ip_frame, placeholder_text="10.0.0.1", width=200
        )
        self.client_server_ip.pack(anchor=tk.W, pady=5)

        # Порт сервера
        port_frame = ctk.CTkFrame(parent, fg_color="transparent")
        port_frame.pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(
            port_frame,
            text="Порт сервера:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        port_row = ctk.CTkFrame(port_frame, fg_color="transparent")
        port_row.pack(fill=tk.X, pady=5)

        self.client_port = ctk.CTkEntry(
            port_row, placeholder_text="1194", width=120
        )
        self.client_port.pack(side=tk.LEFT)

        # VPN IP самого узла (клиента)
        client_ip_frame = ctk.CTkFrame(parent, fg_color="transparent")
        client_ip_frame.pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(
            client_ip_frame,
            text="VPN IP узла (клиента):",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        client_ip_row = ctk.CTkFrame(client_ip_frame, fg_color="transparent")
        client_ip_row.pack(fill=tk.X, pady=5)

        self.client_virtual_ip = ctk.CTkEntry(
            client_ip_row, placeholder_text="10.0.0.2", width=130
        )
        self.client_virtual_ip.pack(side=tk.LEFT)

        ctk.CTkLabel(client_ip_row, text="/", font=("Segoe UI", 14, "bold")).pack(side=tk.LEFT, padx=5)

        self.client_virtual_mask = ctk.CTkEntry(
            client_ip_row, placeholder_text="24", width=60
        )
        self.client_virtual_mask.pack(side=tk.LEFT)

        # Статус подключения
        status_frame = ctk.CTkFrame(parent, fg_color="transparent")
        status_frame.pack(fill=tk.X, pady=(0, 5))

        ctk.CTkLabel(
            status_frame,
            text="Статус подключения:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        status_row = ctk.CTkFrame(status_frame, fg_color="transparent")
        status_row.pack(fill=tk.X, pady=5)

        # Кнопка справа (фиксированная ширина), статус слева. Label'у даём
        # wraplength, чтобы длинный текст переносился на следующую строку
        # и НЕ расширял блок (промт 9 №1). anchor=w + side=left вместе с
        # grid-раскладкой колонок гарантирует стабильную ширину блока.
        ctk.CTkButton(
            status_row, text="Проверить соединение",
            command=self.check_connection, width=180, height=30
        ).pack(side=tk.RIGHT, padx=(5, 0))

        self.connection_status_var = tk.StringVar(value="Отключено")
        self.status_label = ctk.CTkLabel(
            status_row,
            textvariable=self.connection_status_var,
            font=("Segoe UI", 12, "bold"),
            text_color="red",
            anchor="w",
            wraplength=260,
            justify="left",
        )
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)

    def create_server_settings(self, parent):
        """Создаёт настройки для VPN-сервера."""
        # Протокол
        protocol_frame = ctk.CTkFrame(parent, fg_color="transparent")
        protocol_frame.pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(
            protocol_frame,
            text="VPN-протокол:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        current_server_protocol = getattr(self.node, "vpn_server_protocol", VPN_DEFAULT_PROTOCOL) or VPN_DEFAULT_PROTOCOL
        self.server_protocol_var = tk.StringVar(value=current_server_protocol)
        self.server_protocol_combo = ctk.CTkComboBox(
            protocol_frame,
            values=VPN_PROTOCOLS,
            variable=self.server_protocol_var,
            state="readonly",
            width=260
        )
        self.server_protocol_combo.pack(anchor=tk.W, pady=5)

        # VPN IP сервера
        server_ip_frame = ctk.CTkFrame(parent, fg_color="transparent")
        server_ip_frame.pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(
            server_ip_frame,
            text="VPN IP сервера:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        server_ip_row = ctk.CTkFrame(server_ip_frame, fg_color="transparent")
        server_ip_row.pack(fill=tk.X, pady=5)

        self.server_virtual_ip = ctk.CTkEntry(
            server_ip_row, placeholder_text="10.0.0.1", width=130
        )
        self.server_virtual_ip.pack(side=tk.LEFT)

        ctk.CTkLabel(server_ip_row, text="/", font=("Segoe UI", 14, "bold")).pack(side=tk.LEFT, padx=5)

        self.server_virtual_mask = ctk.CTkEntry(
            server_ip_row, placeholder_text="24", width=60
        )
        self.server_virtual_mask.pack(side=tk.LEFT)

        # Порт сервера
        port_frame = ctk.CTkFrame(parent, fg_color="transparent")
        port_frame.pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(
            port_frame,
            text="Порт сервера:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        self.server_port = ctk.CTkEntry(
            port_frame, placeholder_text="1194", width=120
        )
        self.server_port.pack(anchor=tk.W, pady=5)

        # Внутренняя сеть
        network_frame = ctk.CTkFrame(parent, fg_color="transparent")
        network_frame.pack(fill=tk.X, pady=(0, 5))

        ctk.CTkLabel(
            network_frame,
            text="Внутренняя сеть:",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor=tk.W)

        network_row = ctk.CTkFrame(network_frame, fg_color="transparent")
        network_row.pack(fill=tk.X, pady=5)

        self.server_network = ctk.CTkEntry(
            network_row, placeholder_text="10.0.0.0", width=130
        )
        self.server_network.pack(side=tk.LEFT)

        ctk.CTkLabel(network_row, text="/", font=("Segoe UI", 14, "bold")).pack(side=tk.LEFT, padx=5)

        self.server_network_mask = ctk.CTkEntry(
            network_row, placeholder_text="24", width=60
        )
        self.server_network_mask.pack(side=tk.LEFT)

    def load_existing_settings(self):
        """Загружает существующие настройки VPN."""
        # Загрузка настроек клиента
        if self.node.vpn_client_enabled:
            # VPN IP сервера
            if hasattr(self.node, 'vpn_client_server_ip') and self.node.vpn_client_server_ip:
                self.client_server_ip.insert(0, self.node.vpn_client_server_ip)

            # Порт
            if hasattr(self.node, 'vpn_client_port') and self.node.vpn_client_port:
                self.client_port.insert(0, str(self.node.vpn_client_port))

            # VPN IP клиента
            if self.node.vpn_client_tunnel_ip:
                if '/' in self.node.vpn_client_tunnel_ip:
                    ip, mask = self.node.vpn_client_tunnel_ip.split('/')
                    self.client_virtual_ip.insert(0, ip)
                    self.client_virtual_mask.insert(0, mask)

        # Загрузка настроек сервера
        if self.node.vpn_server_enabled:
            # VPN IP сервера
            if self.node.vpn_server_tunnel_ips and len(self.node.vpn_server_tunnel_ips) > 0:
                ip_with_mask = self.node.vpn_server_tunnel_ips[0]
                if '/' in ip_with_mask:
                    ip, mask = ip_with_mask.split('/')
                    self.server_virtual_ip.insert(0, ip)
                    self.server_virtual_mask.insert(0, mask)

            # Порт
            if hasattr(self.node, 'vpn_server_port') and self.node.vpn_server_port:
                self.server_port.insert(0, str(self.node.vpn_server_port))

            # Внутренняя сеть
            if self.node.vpn_server_remote_network:
                self.server_network.insert(0, self.node.vpn_server_remote_network)
                self.server_network_mask.insert(0, self.node.vpn_server_remote_mask)

    def find_vpn_server(self) -> Optional[Node]:
        """Находит узел-сервер VPN, к которому должен подключиться клиент."""
        server_ip = self.client_server_ip.get().strip()
        if not server_ip:
            return None

        # Ищем среди всех узлов на доске
        for node in self.board.nodes:
            if node.id == self.node.id:
                continue  # пропускаем самого себя

            # Проверяем, включён ли на узле VPN-сервер
            if node.vpn_server_enabled:
                # Проверяем VPN IP сервера
                for tunnel_ip in node.vpn_server_tunnel_ips:
                    if '/' in tunnel_ip:
                        ip_part = tunnel_ip.split('/')[0]
                        if ip_part == server_ip:
                            return node

                # Также проверяем реальный IP (на всякий случай)
                if node.vpn_server_real_ip == server_ip:
                    return node

        return None

    def _find_peer(self, server_ip: str, port: str, client_protocol: str):
        """Ищет сервер для клиента. Возвращает (узел или None, текст проблемы)."""
        server_node = self.find_vpn_server()
        if not server_node:
            return None, "Сервер не найден (проверьте IP и порт)"
        server_port = getattr(server_node, 'vpn_server_port', None)
        if not (server_port and str(server_port) == port):
            return None, f"Порт не совпадает (нужен {server_port})"
        server_protocol = getattr(server_node, "vpn_server_protocol", "") or ""
        if client_protocol and server_protocol and client_protocol != server_protocol:
            return None, f"Протокол не совпадает: клиент {client_protocol}, сервер {server_protocol}"
        return server_node, ""

    def check_connection(self):
        """Проверяет, установлено ли соединение с VPN-сервером.

        Помимо совпадения IP и порта, требует совпадения VPN-протокола
        между клиентом и сервером — в реальности туннель не поднимается
        при разных протоколах (промт 8 №3).

        Только показывает результат: настройки узла меняются лишь по кнопке
        «Сохранить» (иначе «Отмена» не отменяла бы привязку к серверу).
        """
        if not self.client_enabled_var.get():
            self.connection_status_var.set("Клиент отключён")
            self.status_label.configure(text_color="orange")
            return

        server_ip = self.client_server_ip.get().strip()
        if not server_ip:
            self.connection_status_var.set("❌ Не указан VPN IP сервера")
            self.status_label.configure(text_color="red")
            return

        client_port = self.client_port.get().strip()
        if not client_port:
            self.connection_status_var.set("❌ Не указан порт сервера")
            self.status_label.configure(text_color="red")
            return

        client_protocol = self.client_protocol_var.get() if hasattr(self, "client_protocol_var") else ""
        server_node, problem = self._find_peer(server_ip, client_port, client_protocol)
        if not server_node:
            self.connection_status_var.set(f"❌ {problem}")
            self.status_label.configure(text_color="red")
            return

        self.connection_status_var.set(f"✅ Подключено к {server_node.name}")
        self.status_label.configure(text_color="green")

    def fill_test_data(self):
        """Заполняет поля VPN-клиента и VPN-сервера тестовыми данными
        для быстрой проверки функциональности (промт 8 №1).
        """
        # Клиент
        try:
            self.client_server_ip.delete(0, tk.END)
            self.client_server_ip.insert(0, "10.8.0.1")
            self.client_port.delete(0, tk.END)
            self.client_port.insert(0, "51820")
            self.client_virtual_ip.delete(0, tk.END)
            self.client_virtual_ip.insert(0, "10.8.0.2")
            self.client_virtual_mask.delete(0, tk.END)
            self.client_virtual_mask.insert(0, "24")
            if hasattr(self, "client_protocol_var"):
                self.client_protocol_var.set(VPN_DEFAULT_PROTOCOL)
        except Exception:
            pass

        # Сервер
        try:
            self.server_virtual_ip.delete(0, tk.END)
            self.server_virtual_ip.insert(0, "10.8.0.1")
            self.server_virtual_mask.delete(0, tk.END)
            self.server_virtual_mask.insert(0, "24")
            self.server_port.delete(0, tk.END)
            self.server_port.insert(0, "51820")
            self.server_network.delete(0, tk.END)
            self.server_network.insert(0, "192.168.100.0")
            self.server_network_mask.delete(0, tk.END)
            self.server_network_mask.insert(0, "24")
            if hasattr(self, "server_protocol_var"):
                self.server_protocol_var.set(VPN_DEFAULT_PROTOCOL)
        except Exception:
            pass

        # Если оба блока включены — сразу проверим соединение
        if self.client_enabled_var.get():
            self._check_connection_later()

    def on_client_toggle(self):
        """Включает/выключает настройки клиента."""
        enabled = self.client_enabled_var.get()
        self.client_switch.configure(text="Включен" if enabled else "Выключен")

        # Если клиент включается, автоматически проверяем соединение
        if enabled:
            self._check_connection_later()

        for widget in self.client_settings.winfo_children():
            self._set_widgets_state(widget, enabled)

    def _check_connection_later(self):
        """Отложенная проверка соединения (окно могло уже закрыться)."""
        def run():
            try:
                if self.dialog.winfo_exists():
                    self.check_connection()
            except tk.TclError:
                pass
        try:
            self.dialog.after(100, run)
        except tk.TclError:
            pass

    def on_server_toggle(self):
        """Включает/выключает настройки сервера."""
        enabled = self.server_enabled_var.get()
        self.server_switch.configure(text="Включен" if enabled else "Выключен")

        for widget in self.server_settings.winfo_children():
            self._set_widgets_state(widget, enabled)

    def _set_widgets_state(self, widget, enabled):
        """Рекурсивно устанавливает состояние виджетов."""
        state = "normal" if enabled else "disabled"

        if isinstance(widget, (ctk.CTkEntry, ctk.CTkButton, ctk.CTkRadioButton, ctk.CTkComboBox)):
            try:
                widget.configure(state=state)
            except:
                pass
        elif isinstance(widget, ctk.CTkFrame):
            for child in widget.winfo_children():
                self._set_widgets_state(child, enabled)

    @staticmethod
    def _parse_port(text: str):
        try:
            value = int(text)
        except ValueError:
            return None
        return value if 1 <= value <= 65535 else None

    def _collect_client(self) -> Optional[Dict[str, Any]]:
        """Проверяет блок «VPN-клиент». Возвращает настройки или None (ошибка показана)."""
        if not self.client_enabled_var.get():
            return {"enabled": False}
        title = "Ошибка в блоке «VPN-клиент»"
        server_ip = self.client_server_ip.get().strip()
        if not server_ip or not validate_ip(server_ip):
            messagebox.showerror(title, "Введите корректный VPN IP сервера, к которому "
                                        "подключается клиент (например, 10.8.0.1).")
            return None
        port = self.client_port.get().strip()
        if not port:
            messagebox.showerror(title, "Введите порт VPN-сервера, к которому подключается клиент.")
            return None
        port_int = self._parse_port(port)
        if port_int is None:
            messagebox.showerror(title, "Порт сервера должен быть числом от 1 до 65535.")
            return None
        virtual_ip = self.client_virtual_ip.get().strip()
        virtual_mask = self.client_virtual_mask.get().strip()
        if not virtual_ip or not validate_ip(virtual_ip):
            messagebox.showerror(title, "Введите корректный собственный VPN IP узла-клиента "
                                        "(например, 10.8.0.2).")
            return None
        if not virtual_mask or not validate_mask(virtual_mask):
            messagebox.showerror(title, "Введите корректную маску туннеля клиента (число 0–32).")
            return None

        # Привязка к серверу: совпадение IP, порта и VPN-протокола
        # (промт 8 №3 — разные протоколы не могут поднять туннель)
        client_protocol = self.client_protocol_var.get() or VPN_DEFAULT_PROTOCOL
        server_node, problem = self._find_peer(server_ip, port, client_protocol)
        if server_node is None and problem.startswith("Протокол"):
            messagebox.showwarning(
                "Протокол не совпадает",
                f"{problem}.\nТуннель не будет установлен — сначала выровняйте протокол.")
        return {
            "enabled": True,
            "server_ip": server_ip,
            "port": port_int,
            "tunnel_ip": f"{virtual_ip}/{virtual_mask}",
            "protocol": client_protocol,
            "peer_id": server_node.id if server_node else None,
            "peer_ip": server_ip if server_node else "",
        }

    def _collect_server(self) -> Optional[Dict[str, Any]]:
        """Проверяет блок «VPN-сервер». Возвращает настройки или None (ошибка показана)."""
        if not self.server_enabled_var.get():
            return {"enabled": False}
        title = "Ошибка в блоке «VPN-сервер»"
        virtual_ip = self.server_virtual_ip.get().strip()
        virtual_mask = self.server_virtual_mask.get().strip()
        if not virtual_ip or not validate_ip(virtual_ip):
            messagebox.showerror(title, "Введите корректный собственный VPN IP этого сервера "
                                        "(адрес сервера в туннеле, например 10.8.0.1).")
            return None
        if not virtual_mask or not validate_mask(virtual_mask):
            messagebox.showerror(title, "Введите корректную маску туннельной сети сервера (число 0–32).")
            return None
        port = self.server_port.get().strip()
        if not port:
            messagebox.showerror(title, "Введите порт, на котором сервер принимает подключения.")
            return None
        port_int = self._parse_port(port)
        if port_int is None:
            messagebox.showerror(title, "Порт сервера должен быть числом от 1 до 65535.")
            return None
        network = self.server_network.get().strip()
        network_mask = self.server_network_mask.get().strip()
        if network and not validate_ip(network):
            messagebox.showerror(title, "Введите корректный IP внутренней сети сервера.")
            return None
        if network_mask and not validate_mask(network_mask):
            messagebox.showerror(title, "Введите корректную маску внутренней сети сервера (число 0–32).")
            return None
        if network and not network_mask:
            messagebox.showerror(title, "Укажите маску внутренней сети сервера (число 0–32).")
            return None
        return {
            "enabled": True,
            "tunnel_ips": [f"{virtual_ip}/{virtual_mask}"],
            "port": port_int,
            "remote_network": network,
            "remote_mask": network_mask,
            "protocol": self.server_protocol_var.get() or VPN_DEFAULT_PROTOCOL,
        }

    def save_vpn(self):
        """Сохраняет настройки VPN.

        Сначала проверяются оба блока, и только если ошибок нет — настройки
        записываются в узел. Ошибка в блоке сервера больше не оставляет
        узел с уже изменённым клиентом.
        """
        client = self._collect_client()
        if client is None:
            return
        server = self._collect_server()
        if server is None:
            return

        node = self.node
        if client["enabled"]:
            node.vpn_client_enabled = True
            node.vpn_client_server_ip = client["server_ip"]
            node.vpn_client_port = client["port"]
            node.vpn_client_tunnel_ip = client["tunnel_ip"]
            node.vpn_client_protocol = client["protocol"]
            node.vpn_client_peer_id = client["peer_id"]
            node.vpn_client_peer_ip = client["peer_ip"]
        else:
            node.vpn_client_enabled = False
            node.vpn_client_server_ip = ""
            node.vpn_client_port = None
            node.vpn_client_tunnel_ip = ""

        if server["enabled"]:
            node.vpn_server_enabled = True
            node.vpn_server_tunnel_ips = list(server["tunnel_ips"])
            node.vpn_server_port = server["port"]
            node.vpn_server_remote_network = server["remote_network"]
            node.vpn_server_remote_mask = server["remote_mask"]
            node.vpn_server_protocol = server["protocol"]
        else:
            node.vpn_server_enabled = False
            node.vpn_server_tunnel_ips = []
            node.vpn_server_port = None
            node.vpn_server_remote_network = ""
            node.vpn_server_remote_mask = ""

        self.result = self.node
        self.dialog.destroy()
