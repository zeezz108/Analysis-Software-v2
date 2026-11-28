"""
Маршруты УБИ — вектор комплексной компьютерной атаки по топологии.

Что показывает
--------------
То, что на плакате «Комплексные компьютерные атаки» выписано вручную:
четыре этапа ККА с маршрутами `ТрО №N.1 → … → ЦО №N`. Здесь это считается
автоматически волновым алгоритмом по графу компонентов всей сети.

Почему схема открывается в браузере
-----------------------------------
Раньше здесь было окно на холсте Tkinter с тремя панелями. На восьми узлах
поле волны разрастается до сотен кружков, и холст с ними не справлялся:
ширину подписи приходится угадывать, надписи наезжают.

Страница пересчитывает волну, число маршрутов и вектор ККА сама — это
арифметика по списку смежности, её незачем гонять через приложение.
Поэтому точку входа ω и цель можно выбирать прямо там.

Что остаётся за Python
----------------------
Критичность V по методике ФСТЭК: она требует поиска по базам CVE и БДУ
почти на два гигабайта. Поиск идёт здесь, в фоновом потоке с прогрессом,
и готовые оценки вкладываются в страницу числами.

Поиск — только через database.vuln_lookup.lookup_component_vulns, как во
всех окнах, показатель P — только is_internet_facing(node, board). Один и
тот же компонент в пределах запуска окна не ищется повторно (models.kka.
VulnSearch), точки входа и компоненты без CPE не ищутся вовсе.
"""

import os
import queue
import tempfile
import threading
from tkinter import messagebox
from typing import Callable, Dict, Optional, Set, Tuple

import customtkinter as ctk

from models.topology_graph import TopologyGraph, build_topology_graph
from utils.page_window import open_page
from utils.kka_html import build_kka_html
from utils.theme import color, sp

__all__ = ["show_kka_routes", "assess_topology"]


def assess_topology(graph: TopologyGraph, board, search,
                    progress: Optional[Callable[[int, int], None]] = None
                    ) -> Tuple[Dict[str, object], Dict[str, Set[int]]]:
    """Оценивает критичность V компонентов графа топологии.

    Args:
        graph: граф компонентов всей топологии
        board: схема сети (узлы-владельцы вершин)
        search: models.kka.VulnSearch — поиск с кешем на запуск окна
        progress: необязательный отчёт о ходе: (сделано, всего)

    Returns:
        (оценки FSTECAssessment по id вершины, классы CWE по id вершины)
    """
    from models.fstec_criticality import assess_component
    from models.kka import SEARCHABLE_TYPES, cwe_numbers

    nodes = {node.id: node for node in board.nodes}
    assessments: Dict[str, object] = {}
    cwe_map: Dict[str, Set[int]] = {}

    items = list(graph.vertices.items())
    for index, (vid, vertex) in enumerate(items):
        if progress is not None and index % 10 == 0:
            progress(index + 1, len(items))
        # Точки входа — физические порты, CPE у них нет; прочие типы вне
        # контракта поиска тоже пропускаются, не открывая базу
        if vertex.is_entry_point or vertex.component_type not in SEARCHABLE_TYPES:
            continue
        node = nodes.get(vertex.node_id)
        # Сама ОС узла ищется как ОС — так же, как в схеме ЭМВОС и паспорте
        ctype = ("os" if getattr(vertex, "category", "") == "os"
                 else vertex.component_type)
        found = search.lookup(vertex.name, ctype, vertex.level_code, node)
        if not found.cves:
            continue
        assessments[vid] = assess_component(
            vertex.node_type, found.cves, search.internet_facing(node),
            vulnerable_percent=search.vulnerable_percent(node),
            bdu_records=found.bdu_records or {})
        cwe_map[vid] = cwe_numbers(found.cves)
    return assessments, cwe_map


class _Progress:
    """Окошко с ходом поиска уязвимостей.

    Поиск идёт в фоновом потоке, результаты забираются через очередь:
    в Python 3.13 обращаться к виджетам из чужого потока нельзя.
    """

    def __init__(self, parent, board):
        self.parent = parent
        self.board = board
        self.graph: TopologyGraph = build_topology_graph(board)
        self.assessments: Dict[str, object] = {}
        self.cwe_map: Dict[str, Set[int]] = {}

        self.window = ctk.CTkToplevel(parent)
        self.window.title("Маршруты УБИ")
        self.window.transient(parent)
        self.window.resizable(False, False)
        self.window.configure(fg_color=color("dialog_bg"))
        self.window.protocol("WM_DELETE_WINDOW", lambda: None)

        frame = ctk.CTkFrame(self.window, fg_color="transparent")
        frame.pack(padx=sp(28), pady=sp(24))

        ctk.CTkLabel(frame, text="Расчёт маршрутов УБИ",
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

                # Базы открываются один раз, поиск кешируется на весь
                # запуск окна: (имя, тип, код уровня, узел)
                search = VulnSearch(self.board)
                assessments, cwe_map = assess_topology(
                    self.graph, self.board, search,
                    progress=lambda done, total: q.put(
                        ("progress", done, total)))
                for vid, assessment in assessments.items():
                    q.put(("vertex", vid, assessment, cwe_map.get(vid, set())))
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
                    _, vid, assessment, cwes = message
                    self.assessments[vid] = assessment
                    self.cwe_map[vid] = cwes

                elif kind == "done":
                    self._bar.set(1.0)
                    self._status.configure(text="Схема готова, открываю…")
                    self._open()
                    return

                elif kind == "error":
                    self._close()
                    messagebox.showerror(
                        "Маршруты УБИ",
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
            page = build_kka_html(self.graph, self.board,
                                  self.assessments, self.cwe_map)
            path = os.path.join(tempfile.gettempdir(), "kka_routes.html")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(page)
            open_page(path, "Маршруты УБИ")
        except Exception as exc:      # noqa: BLE001 — показываем пользователю
            messagebox.showerror(
                "Маршруты УБИ", "Не удалось построить схему: " + str(exc))
        finally:
            self._close()

    def _close(self) -> None:
        try:
            self.window.destroy()
        except Exception:      # noqa: BLE001
            pass


def show_kka_routes(parent, board) -> None:
    """Считает критичность и открывает маршруты УБИ в браузере."""
    if not board.nodes:
        messagebox.showinfo("Маршруты УБИ", "Нет узлов для анализа.")
        return

    graph = build_topology_graph(board)
    if not graph.vertices:
        messagebox.showinfo("Маршруты УБИ",
                            "У узлов не заполнены компоненты — граф пуст.")
        return
    if not graph.entry_points:
        messagebox.showinfo("Маршруты УБИ",
                            "Нет точек входа ω — у узлов не заданы порты.")
        return

    _Progress(parent, board)
