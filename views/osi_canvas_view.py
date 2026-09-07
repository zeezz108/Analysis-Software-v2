"""
Схема разложения топологии по ЭМВОС — по эталону «Общая схема.jpg».

Что показывает
--------------
Каждый узел — рамка с «Ядром ОС» внутри, а в нём вложенные подсистемы:
аппаратная подсистема ввода/вывода с физическим уровнем, логическая
подсистема обмена информацией (канальный, сетевой, транспортный уровни),
подсистемы драйверов, управления доступом, файлами и процессами, и
логическая подсистема формирования видов информации (прикладной уровень,
представления, сеансовый). Слева от ядра — уровни модели ФСТЭК РФ:
аппаратный и пользовательский.

Маркеры χ
---------
Маршрут распространения УБИ подписывается прямо на компоненте, через
который проходит: «IEEE 802.3 (χ1.1)(χ2.1)», как на эталоне. Номер после
точки — номер шага, то есть номер волнового фронта.

Почему схема открывается в браузере
-----------------------------------
Раньше здесь было окно на холсте Tkinter в тысячу строк. Схема состоит из
вложенных блоков с текстом, и браузер раскладывает их сам: меряет ширину
подписей, переносит строки, держит рамки по содержимому. На холсте всё это
приходилось считать вручную.

Разметку готовит `utils/osi_html.py`. Страница самодостаточна — её можно
распечатать в PDF или переслать файлом.
"""

import os
import queue
import tempfile
import threading
import webbrowser
from collections import defaultdict
from tkinter import messagebox

import customtkinter as ctk

from models.osi_decomposition import TopologyDecomposition
from utils.osi_html import build_osi_html
from utils.theme import color, sp

__all__ = ["show_osi_decomposition", "OSIDecompositionView"]


# Цвета маршрутов УБИ — как на эталоне: каждый маршрут своим цветом
ROUTE_COLORS = ["#DC2626", "#2563EB", "#7C3AED", "#059669", "#DB2777"]


def compute_scheme_overlay(board, topology=None):
    """Считает всё, что накладывается на схему ЭМВОС поверх компонентов.

    Возвращает три вещи, которые есть на эталонной схеме:

    * маркеры χ — номер маршрута и шага у каждого компонента, через
      который проходит распространение угрозы;
    * переходы между узлами — те шаги маршрута, где угроза уходит из
      одного узла в другой: на эталоне это длинные цветные линии между
      рамками узлов;
    * вектор ККА — четыре этапа атаки с целями и цепочками CAPEC,
      маркеры α на эталоне.

    Args:
        board: схема сети
        topology: разложение узлов с найденными уязвимостями; нужно для
            вектора ККА, без него считаются только маршруты

    Returns:
        Словарь с ключами markers, routes, crossings, stages, colors
    """
    from collections import defaultdict

    from models.topology_graph import build_topology_graph
    from models.wave import propagate, restore_route

    empty = {"markers": {}, "routes": [], "crossings": [], "stages": [],
             "colors": ROUTE_COLORS}

    graph = build_topology_graph(board)
    if not graph.entry_points:
        return empty

    entry = graph.entry_points[0]
    field = propagate(graph.adjacency, [entry])

    # По одной цели на узел, в порядке удаления от точки входа: первый
    # маршрут короткий, последний уходит через всю сеть — как χ1 и χ3
    deepest = {}
    for vid, depth in field.distance.items():
        vertex = graph.vertices[vid]
        if vertex.is_entry_point:
            continue
        current = deepest.get(vertex.node_id)
        if current is None or depth > field.distance[current]:
            deepest[vertex.node_id] = vid

    markers = defaultdict(list)
    routes = []
    crossings = []

    targets = sorted(deepest.values(), key=lambda v: field.distance[v])
    for number, target in enumerate(targets, start=1):
        route = restore_route(field, target)
        if len(route) < 2:
            continue
        colour = ROUTE_COLORS[(number - 1) % len(ROUTE_COLORS)]
        previous = None
        for step, vid in enumerate(route, start=1):
            vertex = graph.vertices[vid]
            markers[(vertex.node_id, vertex.identifier)].append(
                f"χ{number}.{step}")
            # Шаг, на котором угроза переходит в другой узел
            if previous is not None and previous.node_id != vertex.node_id:
                crossings.append({
                    "from": [previous.node_id, previous.identifier],
                    "to": [vertex.node_id, vertex.identifier],
                    "label": f"χ{number}",
                    "colour": colour,
                })
            previous = vertex
        last = graph.vertices[target]
        routes.append({
            "name": f"χ{number}",
            "colour": colour,
            "text": (f"{len(route)} шагов → {last.node_name} · "
                     f"{last.name.split('||')[0]}"),
        })

    stages = _compute_stages(graph, entry, topology) if topology else []
    return {"markers": dict(markers), "routes": routes,
            "crossings": crossings, "stages": stages, "colors": ROUTE_COLORS}


def _compute_stages(graph, entry, topology):
    """Вектор ККА: четыре этапа атаки с целями и цепочками CAPEC.

    Уязвимости берутся из уже выполненного поиска по компонентам схемы:
    класс слабости CWE у найденных CVE определяет, на каком этапе атаки
    компонент может стать целью.
    """
    import re

    from models.fstec_criticality import assess_component
    from models.kka import build_kka_vector

    cwe_pattern = re.compile(r"\d{1,4}")

    # Узлы на периметре: у них выше показатель доступности P в методике
    internet_facing = set()
    for node in topology.board.nodes:
        if node.type in ("Router", "Internet") or any(
                "wan" in str(port.get("name", "")).lower()
                for port in node.ports):
            internet_facing.add(node.id)

    assessments = {}
    cwe_map = {}
    for node_id, decomposition in topology.decompositions.items():
        for component in decomposition.get_all_components():
            if not component.cve_list or not component.identifier:
                continue
            # Вершина графа топологии, соответствующая компоненту схемы
            vid = next((v for v, vertex in graph.vertices.items()
                        if vertex.node_id == node_id
                        and vertex.identifier == component.identifier), None)
            if vid is None:
                continue
            numbers = set()
            for cve in component.cve_list:
                raw = cve.get("cwe_id") or cve.get("cwe") or ""
                numbers.update(int(x) for x in cwe_pattern.findall(str(raw)))
            cwe_map[vid] = numbers
            assessments[vid] = assess_component(
                graph.vertices[vid].node_type, component.cve_list,
                node_id in internet_facing)

    if not assessments:
        return []

    vector = build_kka_vector(
        graph.adjacency, entry, assessments,
        cwe_of=lambda v: cwe_map.get(v, set()),
        criticality_of=lambda v: getattr(assessments.get(v), "V", 0.0) or 0.0,
        node_of=lambda v: graph.vertices[v].node_id)

    stages = []
    for stage in vector:
        profile = stage.profile
        item = {
            "n": profile.number,
            "name": profile.name,
            "capec": profile.capec_chain,
            "attack": profile.attack_type,
            "result": profile.expected_result,
            "colour": profile.color,
        }
        if stage.reachable and stage.target_id in graph.vertices:
            vertex = graph.vertices[stage.target_id]
            assessment = assessments.get(stage.target_id)
            item.update({
                "node": vertex.node_id,
                "ident": vertex.identifier,
                "target": f"{vertex.node_name} · {vertex.name.split('||')[0]}",
                "cve": getattr(assessment, "cve_id", "") if assessment else "",
                "cwe": ", ".join(f"CWE-{x}" for x in
                                 sorted(cwe_map.get(stage.target_id, set()))[:3]),
            })
        else:
            item["note"] = stage.note
        stages.append(item)
    return stages


class _Progress:
    """Окошко с ходом поиска уязвимостей по компонентам схемы.

    Поиск идёт в фоновом потоке, результат забирается через очередь:
    в Python 3.13 обращаться к виджетам из чужого потока нельзя.
    """

    def __init__(self, parent, board):
        self.parent = parent
        self.board = board
        self.topology = TopologyDecomposition(board)

        self.window = ctk.CTkToplevel(parent)
        self.window.title("Схема ЭМВОС")
        self.window.transient(parent)
        self.window.resizable(False, False)
        self.window.configure(fg_color=color("dialog_bg"))
        self.window.protocol("WM_DELETE_WINDOW", lambda: None)

        frame = ctk.CTkFrame(self.window, fg_color="transparent")
        frame.pack(padx=sp(28), pady=sp(24))

        ctk.CTkLabel(frame, text="Схема разложения по ЭМВОС",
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
            text="Схема откроется в браузере: маршруты УБИ подписаны\n"
                 "прямо на компонентах, щелчок открывает сведения.",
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
                total = len(self.topology.decompositions)
                for index, decomposition in enumerate(
                        self.topology.decompositions.values()):
                    decomposition.find_vulnerabilities()
                    q.put(("progress", index + 1, total))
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
                if message[0] == "progress":
                    done, total = message[1], message[2]
                    self._status.configure(
                        text=f"Поиск уязвимостей… {done} / {total}")
                    self._bar.set(done / max(total, 1))
                elif message[0] == "done":
                    self._bar.set(1.0)
                    self._status.configure(text="Схема готова, открываю…")
                    self._open()
                    return
                elif message[0] == "error":
                    self._close()
                    messagebox.showerror(
                        "Схема ЭМВОС",
                        "Не удалось найти уязвимости: " + message[1])
                    return
        except queue.Empty:
            pass

        try:
            self.window.after(120, lambda: self._poll(q))
        except Exception:      # noqa: BLE001 — окно уже закрыто
            pass

    def _open(self) -> None:
        try:
            overlay = compute_scheme_overlay(self.board, self.topology)
            page = build_osi_html(self.topology, self.board, overlay)
            path = os.path.join(tempfile.gettempdir(), "osi_scheme.html")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(page)
            webbrowser.open("file:///" + path.replace("\\", "/"))
        except Exception as exc:      # noqa: BLE001 — показываем пользователю
            messagebox.showerror(
                "Схема ЭМВОС", "Не удалось построить схему: " + str(exc))
        finally:
            self._close()

    def _close(self) -> None:
        try:
            self.window.destroy()
        except Exception:      # noqa: BLE001
            pass


def show_osi_decomposition(parent, board) -> None:
    """Строит схему ЭМВОС и открывает её в браузере."""
    if not board.nodes:
        messagebox.showinfo("Схема ЭМВОС", "Нет узлов для анализа.")
        return
    _Progress(parent, board)


# Прежнее имя класса — на случай вызова из старого кода
def OSIDecompositionView(parent, board) -> None:      # noqa: N802 — старое имя
    """Совместимость с прежним вызовом."""
    show_osi_decomposition(parent, board)
