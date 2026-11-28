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
точки — номер шага, то есть номер волнового фронта; точка входа — ω.

Точка входа ω
-------------
По умолчанию — обращённая к Интернету: порт, подключённый к узлу
«Интернет», иначе WAN-порт маршрутизатора (раньше бралась первая точка
первого узла в списке — в «схема тест.json» это внутренний АРМ). Сменить
её можно на странице: маршруты χ и вектор ККА посчитаны здесь для каждой
точки входа (compute_scheme_overlays), страница только переключает их.
Межсетевой экран учитывается: волна не проходит через узлы, трафик к
которым из узла-источника запрещён.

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
from collections import defaultdict
from tkinter import messagebox

import customtkinter as ctk

from models.osi_decomposition import TopologyDecomposition
from utils.page_window import open_page
from utils.osi_html import build_osi_html
from utils.theme import color, sp

__all__ = ["show_osi_decomposition", "OSIDecompositionView",
           "compute_scheme_overlay", "compute_scheme_overlays"]


# Цвета маршрутов УБИ — как на эталоне: каждый маршрут своим цветом
ROUTE_COLORS = ["#DC2626", "#2563EB", "#7C3AED", "#059669", "#DB2777"]


def _empty_overlay(entry: str = "") -> dict:
    return {"entry": entry, "markers": {}, "routes": [], "crossings": [],
            "stages": [], "colors": ROUTE_COLORS, "firewall": {}}


def _assess_components(graph, topology, board, matrix=None):
    """Оценки V и классы CWE компонентов схемы по уже найденным уязвимостям.

    Уязвимости берутся из разложения (find_vulnerabilities, единый поиск
    database.vuln_lookup), записи БДУ — из component.bdu_records, если
    разложение их положило. Показатель P — только is_internet_facing(node,
    board), один раз на узел.

    Returns:
        (оценки по id вершины, классы CWE по id вершины)
    """
    from database.vuln_lookup import is_internet_facing
    from models.fstec_criticality import assess_component
    from models.kka import cwe_numbers

    # Вершина графа топологии по паре (узел, идентификатор компонента)
    index = {(vertex.node_id, vertex.identifier): vid
             for vid, vertex in graph.vertices.items() if vertex.identifier}
    nodes = {node.id: node for node in board.nodes}
    facing = {}
    # Доля уязвимых компонентов узла (показатель L) — та же, что в паспорте;
    # её кладёт сюда поиск уязвимостей окна (_Progress), иначе L по умолчанию
    shares = getattr(topology, "vulnerable_shares", None) or {}

    assessments, cwe_map = {}, {}
    for node_id, decomposition in topology.decompositions.items():
        for component in decomposition.get_all_components():
            if not component.cve_list or not component.identifier:
                continue
            vid = index.get((node_id, component.identifier))
            if vid is None:
                continue
            if node_id not in facing:
                facing[node_id] = bool(is_internet_facing(
                    nodes.get(node_id), board, matrix))
            cwe_map[vid] = cwe_numbers(component.cve_list)
            assessments[vid] = assess_component(
                graph.vertices[vid].node_type, component.cve_list,
                facing[node_id],
                vulnerable_percent=shares.get(node_id),
                bdu_records=getattr(component, "bdu_records", None) or {})
    return assessments, cwe_map


class _OverlayContext:
    """Всё, что общее для маршрутов от разных точек входа: граф, экран,
    оценки — считается один раз на построение схемы."""

    def __init__(self, board, topology=None):
        from models.kka import (_matrix_for, entry_origins,
                                firewall_describer, firewall_passable)
        from models.topology_graph import build_topology_graph

        self.board = board
        self.graph = build_topology_graph(board)
        self.matrix = _matrix_for(board)
        self.origins = entry_origins(self.graph, board)
        self.passable_from = firewall_passable(self.graph, board, self.matrix)
        self.describe = firewall_describer(board, self.matrix)
        self.assessments, self.cwe_map = (
            _assess_components(self.graph, topology, board, self.matrix)
            if topology is not None else ({}, {}))
        self.names = {node.id: node.name for node in board.nodes}

    def firewall_labels(self, origin: str):
        """К каким узлам волна из origin не идёт и почему: {узел: причина}.

        Причина — короткая подпись models.kka.firewall_label («экран «X»,
        правило «Y»»): по ней страница собирает узлы в группы по правилам.
        """
        from models.kka import firewall_label
        passable = self.passable_from(origin)
        if passable is None:
            return {}
        blocked = sorted({v.node_id for vid, v in self.graph.vertices.items()
                          if not passable(vid)})
        return {node_id: firewall_label(self.board, origin, node_id, self.matrix)
                for node_id in blocked}

    def entry_title(self, entry: str) -> str:
        vertex = self.graph.vertices[entry]
        title = f"{vertex.node_name} · {vertex.name.split('||')[0]}"
        origin = self.origins.get(entry, "")
        if origin and origin != vertex.node_id and origin in self.names:
            title += f" ← {self.names[origin]}"
        return title


def _overlay_for(ctx: _OverlayContext, entry: str) -> dict:
    """Маркеры χ, переходы между узлами и вектор ККА от одной точки входа."""
    from models.kka import steps_word
    from models.wave import propagate, restore_route

    graph = ctx.graph
    overlay = _empty_overlay(entry)
    origin = ctx.origins.get(entry) or graph.vertices[entry].node_id
    field = propagate(graph.adjacency, [entry],
                      passable=ctx.passable_from(origin))
    overlay["firewall"] = ctx.firewall_labels(origin)
    overlay["origin"] = origin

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
    targets = sorted(deepest.values(), key=lambda v: field.distance[v])
    for number, target in enumerate(targets, start=1):
        route = restore_route(field, target)
        if len(route) < 2:
            continue
        colour = ROUTE_COLORS[(number - 1) % len(ROUTE_COLORS)]
        previous = None
        # Маркер χN.k — k-й шаг маршрута, он же номер волнового фронта.
        # Точка входа — ω (шаг 0), первый компонент после неё — χN.1,
        # как на эталоне: «Порт RJ-45 (ω1)», «IEEE 802.3 (χ1.1)»
        for step, vid in enumerate(route):
            vertex = graph.vertices[vid]
            if step:
                markers[(vertex.node_id, vertex.identifier)].append(
                    f"χ{number}.{step}")
            # Шаг, на котором угроза переходит в другой узел
            if previous is not None and previous.node_id != vertex.node_id:
                overlay["crossings"].append({
                    "from": [previous.node_id, previous.identifier],
                    "to": [vertex.node_id, vertex.identifier],
                    "label": f"χ{number}",
                    "colour": colour,
                })
            previous = vertex
        last = graph.vertices[target]
        overlay["routes"].append({
            "name": f"χ{number}",
            "colour": colour,
            "text": (f"{steps_word(len(route) - 1)} → {last.node_name} · "
                     f"{last.name.split('||')[0]}"),
            # Шаги маршрута по порядку: страница рисует по ним маршрут
            # стрелками и нумерует компоненты (ω, 1, 2, …)
            "path": [[graph.vertices[vid].node_id, graph.vertices[vid].identifier,
                      f"{graph.vertices[vid].node_name} · "
                      f"{graph.vertices[vid].name.split('||')[0]}", vid]
                     for vid in route],
        })
    overlay["markers"] = dict(markers)
    overlay["stages"] = (_compute_stages(ctx, entry, origin)
                         if ctx.assessments else [])
    return overlay


def compute_scheme_overlay(board, topology=None, entry=None):
    """Считает всё, что накладывается на схему ЭМВОС поверх компонентов.

    Возвращает три вещи, которые есть на эталонной схеме:

    * маркеры χ — номер маршрута и шага у каждого компонента, через
      который проходит распространение угрозы;
    * переходы между узлами — те шаги маршрута, где угроза уходит из
      одного узла в другой: на эталоне это длинные цветные линии между
      рамками узлов;
    * вектор ККА — четыре этапа атаки с целями и цепочками CAPEC,
      маркеры α на эталоне.

    Межсетевой экран учитывается: волна от точки входа не проходит через
    узлы, трафик к которым из узла-источника запрещён.

    Args:
        board: схема сети
        topology: разложение узлов с найденными уязвимостями; нужно для
            вектора ККА, без него считаются только маршруты
        entry: точка входа ω (id вершины графа топологии); по умолчанию —
            обращённая к Интернету (default_entry_point)

    Returns:
        Словарь с ключами entry, markers, routes, crossings, stages,
        colors, firewall ({закрытый узел: причина}), origin (узел-источник);
        у каждого маршрута routes[i]["path"] — шаги [узел, идентификатор,
        подпись, вершина] от точки входа до цели
    """
    from models.kka import default_entry_point

    ctx = _OverlayContext(board, topology)
    if not ctx.graph.entry_points:
        return _empty_overlay()
    if entry not in ctx.graph.vertices:
        entry = default_entry_point(ctx.graph, board, ctx.origins)
    return _overlay_for(ctx, entry)


def compute_scheme_overlays(board, topology=None):
    """Наложения для КАЖДОЙ точки входа — страница переключает их сама.

    Точку входа выбирают на странице, как в «Маршрутах УБИ». Маршруты χ
    и вектор ККА для всех точек считаются здесь, в Python, тем же кодом,
    что и для одной: волна по графу в несколько сотен вершин занимает
    миллисекунды, а вектор ККА не приходится повторять на JavaScript.

    Returns:
        {"entries": [{"id", "title", "node", "ident"}], "default": id,
         "overlays": {id: наложение как у compute_scheme_overlay},
         "colors": цвета маршрутов,
         "graph": граф для пути до любого компонента (см. _page_graph)}
    """
    from models.kka import default_entry_point

    ctx = _OverlayContext(board, topology)
    result = {"entries": [], "default": "", "overlays": {},
              "colors": ROUTE_COLORS}
    if not ctx.graph.entry_points:
        return result
    for entry in ctx.graph.entry_points:
        vertex = ctx.graph.vertices[entry]
        result["entries"].append({"id": entry,
                                  "title": ctx.entry_title(entry),
                                  "node": vertex.node_id,
                                  "ident": vertex.identifier})
        result["overlays"][entry] = _overlay_for(ctx, entry)
    result["default"] = default_entry_point(ctx.graph, board, ctx.origins)
    result["graph"] = _page_graph(ctx, result["overlays"])
    return result


def _page_graph(ctx: _OverlayContext, overlays: dict) -> dict:
    """Граф топологии для страницы ЭМВОС: путь от ω до ЛЮБОГО компонента.

    Маршруты χ ведут только к одной цели на узел. Щёлкнув по компоненту
    вне них, пользователь видел лишь пучок связей и не понимал, что
    происходит. Страница по этим данным сама пускает волну от выбранной
    точки входа (тот же обход в ширину, что models.wave.propagate, —
    у компонента на маршруте χ путь совпадает с маршрутом) и рисует путь
    угрозы до щёлкнутого компонента так же, как маршрут χ.

    Returns:
        {"order": [вершины], "adjacency": {вершина: [соседи по порядку]},
         "where": {вершина: [узел, идентификатор]},
         "labels": {вершина: «Узел · компонент»},
         "blocked": {узел-источник: [вершины, закрытые экраном]}}
    """
    graph = ctx.graph
    order = list(graph.vertices)
    blocked = {}
    for overlay in overlays.values():
        origin = overlay.get("origin", "")
        if origin in blocked:
            continue
        passable = ctx.passable_from(origin)
        blocked[origin] = ([] if passable is None
                           else [vid for vid in order if not passable(vid)])
    return {
        "order": order,
        "adjacency": {vid: [t for t in graph.adjacency.get(vid, []) if t in graph.vertices]
                      for vid in order},
        "where": {vid: [graph.vertices[vid].node_id, graph.vertices[vid].identifier]
                  for vid in order},
        "labels": {vid: f"{graph.vertices[vid].node_name} · "
                        f"{graph.vertices[vid].name.split('||')[0]}"
                   for vid in order},
        "blocked": blocked,
    }


def _compute_stages(ctx: _OverlayContext, entry: str, origin: str):
    """Вектор ККА: четыре этапа атаки с целями и цепочками CAPEC.

    Уязвимости берутся из уже выполненного поиска по компонентам схемы:
    класс слабости CWE у найденных CVE определяет, на каком этапе атаки
    компонент может стать целью.
    """
    from models.kka import build_kka_vector, steps_word

    graph = ctx.graph
    assessments, cwe_map = ctx.assessments, ctx.cwe_map
    vector = build_kka_vector(
        graph.adjacency, entry, assessments,
        cwe_of=lambda v: cwe_map.get(v, set()),
        criticality_of=lambda v: getattr(assessments.get(v), "V", 0.0) or 0.0,
        node_of=lambda v: graph.vertices[v].node_id,
        passable_from=ctx.passable_from,
        entry_origin=origin,
        describe_block=ctx.describe)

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
                "steps": steps_word(stage.steps),
            })
            if stage.foothold_id and stage.foothold_id != stage.target_id:
                foothold = graph.vertices[stage.foothold_id]
                item["foothold"] = (f"{foothold.name.split('||')[0]} "
                                    f"({foothold.identifier})")
        else:
            item["note"] = stage.note
        stages.append(item)
    return stages


def _shared_databases(board) -> dict:
    """Базы CVE и БДУ, открытые один раз на построение схемы.

    Передаются в поиск разложения, если он их принимает: тогда базы не
    открываются заново для каждого узла. Нет базы — поиск разложения
    работает как раньше, со своими значениями по умолчанию.
    """
    shared = {}
    try:
        from database.cve_db import CVEDatabase
        shared["cve_db"] = CVEDatabase()
    except Exception:      # noqa: BLE001 — без базы CVE схема строится
        return {}
    try:
        from database.bdu_db import BDUDatabase
        shared["bdu_db"] = BDUDatabase()
    except Exception:      # noqa: BLE001
        pass
    shared["board"] = board
    return shared


def _vulnerable_share(node, decomposition, shared: dict):
    """Доля уязвимых компонентов узла (L) — так же, как в паспорте."""
    if node is None:
        return None
    try:
        from database.vuln_lookup import node_vulnerable_share
        return node_vulnerable_share(
            node, cve_db=shared.get("cve_db"), bdu_db=shared.get("bdu_db"),
            decomposition=decomposition)
    except Exception:      # noqa: BLE001 — без доли L по умолчанию
        return None


def _find_vulnerabilities(decomposition, shared: dict) -> None:
    """Поиск уязвимостей узла разложением — с общими базами, если можно."""
    import inspect
    try:
        params = inspect.signature(decomposition.find_vulnerabilities).parameters
    except (TypeError, ValueError):
        params = {}
    accepts_any = any(p.kind is inspect.Parameter.VAR_KEYWORD
                      for p in params.values())
    kwargs = {key: value for key, value in shared.items()
              if accepts_any or key in params}
    decomposition.find_vulnerabilities(**kwargs)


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
                shared = _shared_databases(self.board)
                shares = {}
                nodes = {node.id: node for node in self.board.nodes}
                for index, (node_id, decomposition) in enumerate(
                        self.topology.decompositions.items()):
                    _find_vulnerabilities(decomposition, shared)
                    shares[node_id] = _vulnerable_share(
                        nodes.get(node_id), decomposition, shared)
                    q.put(("progress", index + 1, total))
                self.topology.vulnerable_shares = shares
                # Маршруты для всех точек входа и страница — тоже здесь, а не
                # в главном потоке: на больших схемах это секунды, и окно
                # программы на это время «зависало»
                q.put(("status", "Строю маршруты УБИ…"))
                overlay = compute_scheme_overlays(self.board, self.topology)
                page = build_osi_html(self.topology, self.board, overlay)
                q.put(("done", page))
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
                elif message[0] == "status":
                    self._status.configure(text=message[1])
                elif message[0] == "done":
                    self._bar.set(1.0)
                    self._status.configure(text="Схема готова, открываю…")
                    self._open(message[1])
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

    def _open(self, page: str) -> None:
        try:
            path = os.path.join(tempfile.gettempdir(), "osi_scheme.html")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(page)
            open_page(path, "Схема ЭМВОС")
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
