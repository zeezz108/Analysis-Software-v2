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

Поиск — только через database.vuln_lookup.lookup_component_vulns, как в
паспорте и других схемах, показатель P — только is_internet_facing(node,
board). Раньше здесь был свой разбор CPE по имени и своё правило P, и один
компонент получал в разных окнах разные CVE и разную критичность.
"""

import os
import queue
import tempfile
import threading
from tkinter import messagebox
from typing import Callable, Dict, Optional, Tuple

import customtkinter as ctk

from models.node import Node
from models.threat_graph import ThreatGraphBuilder
from utils.page_window import open_page
from utils.node_graph_html import build_node_graph_html
from utils.theme import color, sp

__all__ = ["show_threat_graph", "ThreatGraphView", "assess_node_graph",
           "vertex_search_key"]


# Тип компонента по коду уровня — если вершина графа узла сама его не
# хранит. Коды — как в паспорте: h q r d t l z i w p v f а
_TYPE_BY_CODE = {
    "f": "protocol", "z": "protocol", "l": "protocol", "t": "protocol",
    "d": "protocol", "r": "protocol",
    "i": "subsystem", "w": "subsystem", "p": "subsystem", "v": "subsystem",
    "a": "hardware", "а": "hardware",
    "h": "peripheral",
}


def vertex_search_key(vertex) -> Tuple[str, str, str]:
    """Что искать для вершины графа узла: (имя, тип компонента, код уровня).

    Вершина графа узла может хранить тип, код и полное имя компонента сама
    (граф узла собран как подграф общего графа) — тогда ищется ровно то же,
    что в паспорте и «Маршрутах УБИ». Иначе тип и код выводятся из уровня
    GraphLevel. Точка входа получает тип «interface» — поиск по ней не ведётся.
    """
    from models.threat_graph import GRAPH_LEVEL_CODES

    level = getattr(vertex, "level", None)
    level_name = str(getattr(level, "name", "") or "")
    name = (getattr(vertex, "full_name", "") or getattr(vertex, "component_name", "")
            or getattr(vertex, "label", ""))
    code = (getattr(vertex, "level_code", "")
            or GRAPH_LEVEL_CODES.get(level, "") or "q")

    ctype = getattr(vertex, "component_type", "") or ""
    if getattr(vertex, "category", "") == "os":
        # Сама ОС узла ищется как ОС — так же, как в схеме ЭМВОС и паспорте
        ctype = "os"
    if not ctype:
        if level_name == "ENTRY_POINT" or getattr(vertex, "is_entry_point", False):
            ctype = "interface"
        elif code == "q":
            # Прикладной уровень: программа узла (есть имя компонента с CPE)
            # или прикладной протокол
            ctype = "software" if getattr(vertex, "component_name", "") \
                else "protocol"
        else:
            ctype = _TYPE_BY_CODE.get(code, "")
    return name, ctype, code


def assess_node_graph(graph, node, search,
                      progress: Optional[Callable[[int, int], None]] = None
                      ) -> Dict[str, object]:
    """Оценки V вершин графа узла — единым поиском и с кешем.

    Args:
        graph: ThreatGraph узла
        node: узел-владелец
        search: models.kka.VulnSearch (базы, кеш, P через is_internet_facing)
        progress: необязательный отчёт о ходе: (сделано, всего)

    Returns:
        Оценки FSTECAssessment по id вершины
    """
    from models.fstec_criticality import assess_component

    assessments: Dict[str, object] = {}
    facing = search.internet_facing(node)
    total = len(graph.vertices)
    for index, vertex in enumerate(graph.vertices):
        if progress is not None and index % 5 == 0:
            progress(index + 1, total)
        name, ctype, code = vertex_search_key(vertex)
        found = search.lookup(name, ctype, code, node)
        if not found.cves:
            continue
        assessments[vertex.id] = assess_component(
            node.type, found.cves, facing,
            vulnerable_percent=search.vulnerable_percent(node),
            bdu_records=found.bdu_records or {})
    return assessments


class _Progress:
    """Окошко с ходом поиска уязвимостей для компонентов узла.

    Поиск идёт в фоновом потоке, результаты забираются через очередь:
    в Python 3.13 обращаться к виджетам из чужого потока нельзя.
    """

    def __init__(self, parent, node: Node, board=None):
        self.parent = parent
        self.node = node
        self.board = board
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
                from models.kka import VulnSearch

                # Базы открываются один раз, поиск кешируется на запуск окна
                search = VulnSearch(self.board)
                assessments = assess_node_graph(
                    self.graph, self.node, search,
                    progress=lambda done, total: q.put(
                        ("progress", done, total)))
                for vid, assessment in assessments.items():
                    q.put(("vertex", vid, assessment))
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
            open_page(path, f"Граф угроз узла «{self.node.name}»")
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


def show_threat_graph(parent, node: Node, board=None) -> None:
    """Строит граф угроз узла и открывает его в браузере.

    Args:
        parent: окно-владелец
        node: узел
        board: схема сети — нужна, чтобы показатель P (доступность из
            Интернета) считался по матрице связности, как в других окнах.
            Без неё is_internet_facing решает по самому узлу
    """
    if board is None:
        board = getattr(parent, "board", None)
    graph = ThreatGraphBuilder(node).build()
    if not graph.vertices:
        messagebox.showinfo(
            "Граф угроз",
            "У узла не заполнены компоненты — граф пуст.")
        return
    _Progress(parent, node, board)


# Прежнее имя: контекстное меню узла вызывало класс напрямую
def ThreatGraphView(parent, node: Node, board=None) -> None:      # noqa: N802
    """Совместимость с прежним вызовом из контекстного меню."""
    show_threat_graph(parent, node, board)
