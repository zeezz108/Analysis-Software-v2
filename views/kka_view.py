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
и готовые оценки вкладываются в страницу числами. Занимает это около
десяти секунд на трёх узлах.
"""

import os
import queue
import re
import tempfile
import threading
import webbrowser
from tkinter import messagebox
from typing import Dict, Set, Tuple

import customtkinter as ctk

from models.topology_graph import TopologyGraph, build_topology_graph
from utils.kka_html import build_kka_html
from utils.theme import color, sp

__all__ = ["show_kka_routes"]


_CWE_RE = re.compile(r"\d{1,4}")


def _cwe_set(cves) -> Set[int]:
    """Номера CWE из выборки уязвимостей — по ним подбираются цели этапов."""
    found: Set[int] = set()
    for cve in cves or []:
        raw = cve.get("cwe_id") or cve.get("cwe") or ""
        for piece in _CWE_RE.findall(str(raw)):
            found.add(int(piece))
    return found


def _lookup(vertex, cve_db, bdu_db, extract_cpe, protocol_cpe, level_filter):
    """Ищет уязвимости одного компонента с отбором по уровню модели УБИ."""
    raw = []
    if vertex.component_type == "protocol":
        cpe = protocol_cpe(vertex.name)
        if cpe:
            raw = cve_db.get_cves_for_component(cpe["vendor"], cpe["product"])
    elif vertex.component_type in ("hardware", "software", "peripheral"):
        key = (vertex.name.split(":", 1)[1].strip()
               if ":" in vertex.name else vertex.name)
        cpe = extract_cpe(key)
        if cpe and cpe.get("vendor"):
            raw = cve_db.get_cves_for_component(
                cpe["vendor"], cpe.get("product"), cpe.get("version"))

    if not raw:
        return [], {}

    cves = level_filter(raw, vertex.level_code, vertex.name, limit=10)
    if not cves:
        return [], {}

    records = {}
    if getattr(bdu_db, "available", False):
        records = bdu_db.get_many_by_cve([c.get("cve_id", "") for c in cves])
    return cves, records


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

        ctk.CTkLabel(
            frame,
            text="Схема откроется в браузере: там выбираются\n"
                 "точка входа ω и цель, маршруты пересчитываются на месте.",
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
                from utils.cpe_utils import (extract_cpe_components,
                                             get_protocol_cpe)
                from utils.level_filter import filter_cves_by_level

                cve_db = CVEDatabase()
                bdu_db = BDUDatabase()

                # Один и тот же компонент встречается на многих узлах —
                # результат кешируется по (уровень, имя), иначе поиск
                # занял бы минуты вместо секунд
                cache: Dict[Tuple[str, str], Tuple[list, dict]] = {}

                internet_facing = {
                    n.id for n in self.board.nodes
                    if n.type in ("Router", "Internet")
                }

                items = list(self.graph.vertices.items())
                for index, (vid, vertex) in enumerate(items):
                    if index % 10 == 0:
                        q.put(("progress", index + 1, len(items)))

                    if vertex.is_entry_point:
                        continue

                    key = (vertex.level_code, vertex.name)
                    if key in cache:
                        cves, bdu_records = cache[key]
                    else:
                        cves, bdu_records = _lookup(
                            vertex, cve_db, bdu_db, extract_cpe_components,
                            get_protocol_cpe, filter_cves_by_level)
                        cache[key] = (cves, bdu_records)

                    if not cves:
                        continue

                    assessment = assess_component(
                        vertex.node_type, cves,
                        is_internet_facing=vertex.node_id in internet_facing,
                        bdu_records=bdu_records)
                    q.put(("vertex", vid, assessment, _cwe_set(cves)))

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
            webbrowser.open("file:///" + path.replace("\\", "/"))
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
