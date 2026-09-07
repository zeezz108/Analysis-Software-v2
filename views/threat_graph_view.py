"""
Граф угроз одного узла — по эталону Grafy_1_ARM.jpg.

Что показывает
--------------
Компоненты узла как вершины, разложенные по уровням модели УБИ и ЭМВОС,
и рёбра между ними — пути, которыми угроза проходит внутрь узла. Сплошной
кружок — целевой объект (ЦО), пунктирный — транзитный (ТрО); роль берётся
из структуры графа, а не из наличия уязвимостей (см. `ThreatGraph.roles`).

Почему схема открывается в браузере
-----------------------------------
Раньше здесь было окно на холсте Tkinter в полторы тысячи строк: раскладка,
ручная разводка рёбер с обходом занятых каналов, подбор ширины подписей.
Холст плохо подходит для схемы такого размера — ширину текста приходится
угадывать, надписи наезжают, мелкий масштаб не читается.

Разметку и раскладку теперь готовит `utils/node_graph_html.py`, а браузер
меряет текст сам и даёт плавный масштаб. Страница самодостаточна: её можно
распечатать в PDF или переслать файлом.

Что остаётся за Python
----------------------
Критичность V по методике ФСТЭК: она требует поиска по базам CVE и БДУ
почти на два гигабайта. Поиск идёт здесь, в фоновом потоке с прогрессом,
и готовые оценки вкладываются в страницу числами.
"""

import os
import queue
import tempfile
import threading
import webbrowser
from tkinter import messagebox
from typing import Dict

import customtkinter as ctk

from models.node import Node
from models.threat_graph import ThreatGraphBuilder
from utils.node_graph_html import build_node_graph_html
from utils.theme import color, sp

__all__ = ["show_threat_graph", "ThreatGraphView"]


class _Progress:
    """Окошко с ходом поиска уязвимостей для компонентов узла.

    Поиск идёт в фоновом потоке, результаты забираются через очередь:
    в Python 3.13 обращаться к виджетам из чужого потока нельзя.
    """

    def __init__(self, parent, node: Node):
        self.parent = parent
        self.node = node
        self.graph = ThreatGraphBuilder(node).build()
        self.assessments: Dict[str, object] = {}

        self.window = ctk.CTkToplevel(parent)
        self.window.title("Граф угроз")
        self.window.transient(parent)
        self.window.resizable(False, False)
        self.window.configure(fg_color=color("dialog_bg"))
        self.window.protocol("WM_DELETE_WINDOW", lambda: None)

        frame = ctk.CTkFrame(self.window, fg_color="transparent")
        frame.pack(padx=sp(28), pady=sp(24))

        ctk.CTkLabel(frame, text=f"Граф угроз — {node.name}",
                     font=("Segoe UI", sp(15), "bold"),
                     text_color=color("text_primary")).pack(anchor="w")
        self._status = ctk.CTkLabel(
            frame, text="Поиск уязвимостей…", font=("Segoe UI", sp(11)),
            text_color=color("text_secondary"))
        self._status.pack(anchor="w", pady=(sp(8), sp(10)))

        self._bar = ctk.CTkProgressBar(frame, width=sp(320))
        self._bar.set(0.0)
        self._bar.pack()

        ctk.CTkLabel(
            frame,
            text="Схема откроется в браузере: щелчок по вершине\n"
                 "показывает её связи и сведения о компоненте.",
            font=("Segoe UI", sp(10)), justify="left",
            text_color=color("text_muted")).pack(anchor="w", pady=(sp(12), 0))

        self.window.update_idletasks()
        self._centre()
        self._start()

    def _centre(self) -> None:
        try:
            self.window.geometry(
                "+%d+%d" % (
                    self.parent.winfo_rootx()
                    + (self.parent.winfo_width() - self.window.winfo_width()) // 2,
                    self.parent.winfo_rooty()
                    + (self.parent.winfo_height() - self.window.winfo_height()) // 3))
        except Exception:      # noqa: BLE001 — положение окна некритично
            pass

    def _start(self) -> None:
        q: queue.Queue = queue.Queue()

        def worker():
            try:
                from database.bdu_db import BDUDatabase
                from database.cve_db import CVEDatabase
                from models.fstec_criticality import assess_component
                from models.threat_graph import GRAPH_LEVEL_CODES
                from utils.cpe_utils import (extract_cpe_components,
                                             get_protocol_cpe)
                from utils.level_filter import filter_cves_by_level

                db = CVEDatabase()
                bdu = BDUDatabase()

                internet_facing = self.node.type in ("Router", "Internet") or any(
                    p.get("port_type") == "wan" or "wan" in p.get("name", "").lower()
                    for p in self.node.ports)

                total = len(self.graph.vertices)
                for index, vertex in enumerate(self.graph.vertices):
                    if index % 5 == 0:
                        q.put(("progress", index + 1, total))

                    vendor = product = version = ""
                    if vertex.component_name:
                        cpe = extract_cpe_components(vertex.component_name)
                        vendor = cpe.get("vendor", "")
                        product = cpe.get("product", "")
                        version = cpe.get("version", "")
                    if not vendor:
                        proto = get_protocol_cpe(vertex.label)
                        if proto:
                            vendor, product = proto["vendor"], proto["product"]
                    if not vendor or not product:
                        continue

                    cves = db.get_cves_for_component(vendor, product, version)
                    if not cves and version:
                        cves = db.get_cves_for_component(vendor, product, "")
                    if not cves:
                        continue

                    # Отбор по уровню: выборка по CPE относится к продукту
                    # целиком, поэтому без фильтра критичность вершины
                    # считалась бы по чужим уязвимостям
                    cves = filter_cves_by_level(
                        cves,
                        level_code=GRAPH_LEVEL_CODES.get(vertex.level, "q"),
                        component_name=vertex.component_name or vertex.label,
                        limit=10)
                    if not cves:
                        continue

                    # Данные БДУ ФСТЭК: наличие эксплойта даёт показатель E,
                    # русское описание — показатель H
                    records = bdu.get_many_by_cve(
                        [c.get("cve_id", "") for c in cves]) if bdu.available else {}

                    q.put(("vertex", vertex.id, assess_component(
                        self.node.type, cves, internet_facing,
                        bdu_records=records)))

                q.put(("done",))
            except Exception as exc:      # noqa: BLE001 — показываем пользователю
                q.put(("error", str(exc)))

        threading.Thread(target=worker, daemon=True).start()
        self._poll(q)

    def _poll(self, q: queue.Queue) -> None:
        """Забирает результаты из фонового потока (Python 3.13 safe)."""
        try:
            while True:
                message = q.get_nowait()
                kind = message[0]

                if kind == "progress":
                    done, total = message[1], message[2]
                    self._status.configure(
                        text=f"Поиск уязвимостей… {done} / {total}")
                    self._bar.set(done / max(total, 1))

                elif kind == "vertex":
                    self.assessments[message[1]] = message[2]

                elif kind == "done":
                    self._bar.set(1.0)
                    self._status.configure(text="Схема готова, открываю…")
                    self._open()
                    return

                elif kind == "error":
                    self._close()
                    messagebox.showerror(
                        "Граф угроз",
                        "Не удалось оценить критичность: " + message[1])
                    return
        except queue.Empty:
            pass

        try:
            self.window.after(120, lambda: self._poll(q))
        except Exception:      # noqa: BLE001 — окно уже закрыто
            pass

    def _open(self) -> None:
        try:
            page = build_node_graph_html(self.graph, self.assessments)
            safe = "".join(ch if ch.isalnum() else "_" for ch in self.node.name)
            path = os.path.join(tempfile.gettempdir(),
                                f"threat_graph_{safe or 'node'}.html")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(page)
            webbrowser.open("file:///" + path.replace("\\", "/"))
        except Exception as exc:      # noqa: BLE001 — показываем пользователю
            messagebox.showerror(
                "Граф угроз", "Не удалось построить схему: " + str(exc))
        finally:
            self._close()

    def _close(self) -> None:
        try:
            self.window.destroy()
        except Exception:      # noqa: BLE001
            pass


def show_threat_graph(parent, node: Node) -> None:
    """Строит граф угроз узла и открывает его в браузере."""
    graph = ThreatGraphBuilder(node).build()
    if not graph.vertices:
        messagebox.showinfo(
            "Граф угроз",
            "У узла не заполнены компоненты — граф пуст.")
        return
    _Progress(parent, node)


# Прежнее имя: контекстное меню узла вызывало класс напрямую
def ThreatGraphView(parent, node: Node) -> None:      # noqa: N802 — старое имя
    """Совместимость с прежним вызовом из контекстного меню."""
    show_threat_graph(parent, node)
