"""
Экспорт схемы разложения по ЭМВОС в самостоятельную HTML-страницу.

Эталон
------
«Общая схема.jpg»: каждый узел — рамка с заголовком, внутри «Ядро ОС»,
а в нём вложенные подсистемы:

    Аппаратная подсистема ввода/вывода     Логическая подсистема обмена
      Физический уровень ЭМВОС               информацией
        Внешний интерфейс                      Канальный · Сетевой ·
        Сетевые протоколы                      Транспортный уровни

    Подсистема драйверов · управления доступом · файлами · процессами

    Логическая подсистема формирования видов информации
      Прикладной · Уровень представления · Сеансовый

Слева от узла — уровни модели ФСТЭК РФ: аппаратный и пользовательский.

Чем отличается от графа угроз
-----------------------------
`utils/node_graph_html.py` рисует граф: вершины и рёбра, по которым идёт
угроза. Здесь — структурная схема: что из чего состоит. Компоненты те же,
но показаны вложенными блоками, а не кружками, как на эталоне.

Маркеры χ
---------
Маршрут распространения УБИ подписывается прямо на компоненте, через
который проходит: «IEEE 802.3 (χ1.1)(χ2.1)». Номер после точки — номер
шага, то есть номер волнового фронта: точка входа — ω, первый компонент
после неё — χN.1, как на эталоне.

Точка входа ω выбирается на странице. Маршруты χ и вектор ККА для всех
точек входа посчитаны заранее (views/osi_canvas_view.compute_scheme_overlays),
страница только переключает наложение.
"""

from __future__ import annotations

import html
from typing import Dict, List, Mapping, Optional, Sequence

from models.osi_decomposition import LEVEL_NAMES, OSILevel, level_code_for
from utils.kka_html import FW_PANEL_CSS, FW_PANEL_JS, script_json

__all__ = ["build_osi_html"]


# Подписи подсистем на эталоне: у каждого уровня своя строка о назначении
LEVEL_SUBTITLES = {
    OSILevel.DATA_LINK: "Передача фрейма",
    OSILevel.NETWORK: "Передача пакетов",
    OSILevel.TRANSPORT: "Образование единой транспортной системы",
    OSILevel.APPLICATION: "Передача прикладных данных",
    OSILevel.PRESENTATION: "Кодирование, декодирование",
    OSILevel.SESSION: "Управление сессиями",
}

# Подсистемы ядра ОС: как компоненты уровня KERNEL раскладываются по
# четырём блокам эталона. Основной признак — код уровня модели УБИ
# (level_code_for: i, w, p, v), запасной — слова в названии
KERNEL_BLOCKS = [
    ("Подсистема драйверов устройств", "i", ("драйвер",)),
    ("Подсистема управления доступом", "w", ("доступ", "разграничен")),
    ("Подсистема управления файлами", "p", ("файл", "ntfs", "fat32", "xfs",
                                            "ext4", "btrfs")),
    ("Подсистема управления процессами", "v", ("процесс", "озу",
                                               "прикладным по")),
]

# Уровни, у которых на схеме есть своё место. Компоненты остальных уровней
# (если модель разложения добавит новые) выводятся блоком «Прочие уровни»,
# а не пропадают
PLACED_LEVELS = {OSILevel.PHYSICAL, OSILevel.DATA_LINK, OSILevel.NETWORK,
                 OSILevel.TRANSPORT, OSILevel.SESSION, OSILevel.PRESENTATION,
                 OSILevel.APPLICATION, OSILevel.HARDWARE, OSILevel.KERNEL,
                 OSILevel.USER}

# Операционная система на эталоне подписана заголовком блока «Ядро ОС»,
# а не стоит среди подсистем
OS_PREFIX = "ОС:"


def _esc(text: object) -> str:
    return html.escape(str(text or ""), quote=True)


def _clean(name: str) -> str:
    """Убирает служебный CPE-суффикс и приставку вида «Процессор: »."""
    text = str(name or "").split("||", 1)[0].strip()
    return text


def _is_os_component(component) -> bool:
    """Сама ОС узла. Разложение помечает её category='os'; запасной признак —
    префикс «ОС:» (у сервера из окна узла бывает «ОС сервера:», «Cisco IOS:»)."""
    if getattr(component, "category", "") == "os":
        return True
    return _clean(component.name).startswith(OS_PREFIX)


def _os_title(component) -> str:
    """Название ОС для заголовка «Ядро ОС»: без префикса «ОС …:»."""
    text = _clean(component.name)
    return text.split(":", 1)[1].strip() if ":" in text else text


def _kernel_code(component) -> str:
    """Код подсистемы ядра (i, w, p, v) или '' — если не определить."""
    try:
        return str(level_code_for(component) or "")
    except Exception:      # noqa: BLE001 — тогда решают слова в названии
        return ""


def _split_kernel(components: Sequence) -> List[tuple]:
    """Раскладывает компоненты ядра ОС по четырём подсистемам эталона."""
    blocks: List[tuple] = []
    used = set()
    codes = {id(c): _kernel_code(c) for c in components}
    for title, code, keywords in KERNEL_BLOCKS:
        picked = []
        for component in components:
            if id(component) in used:
                continue
            name = _clean(component.name).lower()
            by_code = codes[id(component)] == code
            by_name = (codes[id(component)] not in ("i", "w", "p", "v")
                       and any(word in name for word in keywords))
            if by_code or by_name:
                picked.append(component)
                used.add(id(component))
        blocks.append((title, picked))

    rest = [c for c in components if id(c) not in used]
    if rest:
        blocks.append(("Прочие подсистемы", rest))
    return blocks


def _split_physical(components: Sequence) -> List[tuple]:
    """Делит физический уровень на внешние интерфейсы и сетевые протоколы."""
    interfaces = [c for c in components if c.component_type == "interface"]
    protocols = [c for c in components if c.component_type != "interface"]
    blocks = []
    if interfaces:
        blocks.append(("Внешний интерфейс", interfaces))
    if protocols:
        blocks.append(("Сетевые протоколы", protocols))
    return blocks


def _as_overlays(overlay: Optional[Mapping]) -> dict:
    """Приводит наложение к виду «по точкам входа».

    Принимает и одно наложение (compute_scheme_overlay — как раньше),
    и набор для всех точек входа (compute_scheme_overlays).
    """
    overlay = overlay or {}
    if "overlays" in overlay:
        return dict(overlay)
    entry = overlay.get("entry", "") or "ω"
    return {"entries": [{"id": entry, "title": "", "node": "", "ident": ""}]
            if overlay else [],
            "default": entry if overlay else "",
            "overlays": {entry: overlay} if overlay else {},
            "colors": overlay.get("colors", [])}


def _page_overlay(overlay: Mapping, keys_by_node: Mapping[str, Mapping[str, str]],
                  entry_key: str, index: Optional[Mapping[str, int]] = None) -> dict:
    """Наложение одной точки входа для страницы: ключи ячеек вместо пар
    (узел, идентификатор компонента).

    index — номера вершин графа страницы (OV.g). С ним шаги маршрутов
    передаются номерами вершин («pi»), подписи страница берёт из графа:
    на сложной схеме подписи шагов 190 точек входа весили бы мегабайты."""
    def key(node_id, identifier):
        return keys_by_node.get(node_id, {}).get(identifier)

    markers: Dict[str, List[str]] = {}
    for (node_id, identifier), marks in (overlay.get("markers") or {}).items():
        cell = key(node_id, identifier)
        if cell:
            markers.setdefault(cell, []).extend(marks)

    cross = []
    for crossing in overlay.get("crossings") or []:
        a = key(*crossing["from"])
        b = key(*crossing["to"])
        if a and b:
            cross.append([a, b, crossing["label"], crossing["colour"]])

    stages = []
    for stage in overlay.get("stages") or []:
        item = dict(stage)
        if stage.get("node") and stage.get("ident"):
            cell = key(stage["node"], stage["ident"])
            if cell:
                item["key"] = cell
        item.pop("node", None)
        item.pop("ident", None)
        stages.append(item)

    routes = []
    for route in overlay.get("routes") or []:
        item = {k: v for k, v in route.items() if k != "path"}
        path = route.get("path") or []
        if index and path and all(len(step) > 3 and step[3] in index for step in path):
            item["pi"] = [index[step[3]] for step in path]
        else:
            # Шаги маршрута — ячейками страницы; шаг без ячейки (компонент не
            # на схеме) остаётся с пустым ключом, чтобы номера шагов не сбились
            item["p"] = [[key(step[0], step[1]) or "", step[2]] for step in path]
        routes.append(item)

    firewall = overlay.get("firewall") or {}
    if not isinstance(firewall, Mapping):      # старое наложение — список строк
        firewall = {}
    return {"w": entry_key, "m": markers, "x": cross, "r": routes, "s": stages,
            "fw": dict(firewall), "o": overlay.get("origin", "")}


def build_osi_html(topology, board,
                   overlay: Optional[Mapping] = None,
                   title: str = "Схема ЭМВОС") -> str:
    """Собирает страницу со схемой разложения топологии по ЭМВОС.

    Args:
        topology: TopologyDecomposition — разложение всех узлов
        board: схема сети (нужен порядок узлов)
        overlay: то, что накладывается поверх компонентов — маркеры χ,
            описания маршрутов, переходы между узлами и вектор ККА;
            одно наложение (views.osi_canvas_view.compute_scheme_overlay)
            или наложения для всех точек входа (compute_scheme_overlays) —
            тогда точка входа выбирается на странице
        title: заголовок страницы

    Returns:
        Готовый HTML одной строкой
    """
    overlays = _as_overlays(overlay)

    nodes_html: List[str] = []
    details: Dict[str, dict] = {}
    all_links: List[list] = []
    keys_by_node: Dict[str, Dict[str, str]] = {}
    counter = 0

    for node in board.nodes:
        # «Интернет» — абстрактный узел провайдера, у него нет ни ядра ОС,
        # ни аппаратной части: раскладывать его по уровням ЭМВОС незачем
        if node.type == "Internet":
            continue
        decomposition = topology.get_node_decomposition(node.id)
        if decomposition is None:
            continue
        levels = decomposition.get_nonempty_levels()
        if not levels:
            continue

        # Ключ ячейки по идентификатору компонента: связи заданы
        # идентификаторами, а рисуются между элементами страницы
        keys_by_identifier: Dict[str, str] = {}

        def cells(components) -> str:
            """Плитки компонентов. Маркеры χ и α ставит страница — они
            зависят от выбранной точки входа."""
            nonlocal counter
            out = []
            for component in components:
                counter += 1
                key = f"c{counter}"
                details[key] = {
                    "n": _clean(component.name),
                    "i": component.identifier,
                    "l": LEVEL_NAMES.get(component.level, ""),
                    "t": component.component_type,
                    "d": component.description or "",
                    "o": component.origin or "",
                    "nn": node.name,
                    "cve": [c.get("cve_id", "") for c in
                            (component.cve_list or [])][:6],
                }
                if component.identifier:
                    keys_by_identifier.setdefault(component.identifier, key)
                classes = "cell" + (" vuln" if component.has_vulnerability
                                    else "")
                out.append(
                    f'<div class="{classes}" data-id="{key}">'
                    f'<b class="alpha" hidden></b>'
                    f'<span class="nm">{_esc(_clean(component.name))}</span>'
                    f'<span class="mk"></span>'
                    f'<u class="alpha-detail" hidden></u></div>')
            return "".join(out)

        def level_box(level: OSILevel, inner: str = "") -> str:
            components = decomposition.get_components_by_level(level)
            if not components and not inner:
                return ""
            subtitle = LEVEL_SUBTITLES.get(level, "")
            body = inner or cells(components)
            return (f'<div class="level">'
                    f'<div class="level-title">{_esc(LEVEL_NAMES.get(level, ""))}</div>'
                    + (f'<div class="level-sub">{_esc(subtitle)}</div>'
                       if subtitle else "")
                    + f'<div class="cells">{body}</div></div>')

        # --- Аппаратная подсистема ввода/вывода ---
        physical = decomposition.get_components_by_level(OSILevel.PHYSICAL)
        physical_inner = "".join(
            f'<div class="sub"><div class="sub-title">{_esc(sub_title)}</div>'
            f'<div class="cells">{cells(items)}</div></div>'
            for sub_title, items in _split_physical(physical))
        hardware_io = (
            f'<section class="sys io"><h4>Аппаратная подсистема '
            f'ввода/вывода</h4>'
            f'<div class="level"><div class="level-title">'
            f'{_esc(LEVEL_NAMES[OSILevel.PHYSICAL])}</div>'
            f'<div class="row">{physical_inner}</div></div></section>'
            if physical else "")

        # --- Логическая подсистема обмена информацией ---
        exchange_levels = "".join(
            level_box(level) for level in
            (OSILevel.DATA_LINK, OSILevel.NETWORK, OSILevel.TRANSPORT))
        exchange = (f'<section class="sys exchange">'
                    f'<h4>Логическая подсистема обмена информацией</h4>'
                    f'<div class="row">{exchange_levels}</div></section>'
                    if exchange_levels else "")

        # --- Подсистемы ядра ОС ---
        kernel = list(decomposition.get_components_by_level(OSILevel.KERNEL))
        os_items = [c for c in kernel if _is_os_component(c)]
        kernel = [c for c in kernel if c not in os_items]
        os_title = (" · " + ", ".join(_os_title(c) for c in os_items)
                    if os_items else "")
        kernel_html = "".join(
            f'<section class="sys kernel"><h4>{_esc(block_title)}</h4>'
            f'<div class="cells">{cells(items)}</div></section>'
            for block_title, items in _split_kernel(kernel) if items)

        # --- Логическая подсистема формирования видов информации ---
        forming_levels = "".join(
            level_box(level) for level in
            (OSILevel.APPLICATION, OSILevel.PRESENTATION, OSILevel.SESSION))
        forming = (f'<section class="sys forming">'
                   f'<h4>Логическая подсистема формирования видов '
                   f'информации</h4>'
                   f'<div class="row">{forming_levels}</div></section>'
                   if forming_levels else "")

        # --- Уровни модели ФСТЭК: слева от ядра ---
        side = []
        hardware = decomposition.get_components_by_level(OSILevel.HARDWARE)
        if hardware:
            side.append(
                f'<section class="sys fstec"><h4>Аппаратный уровень '
                f'модели ФСТЭК РФ</h4>'
                f'<div class="cells">{cells(hardware)}</div></section>')
        user = decomposition.get_components_by_level(OSILevel.USER)
        if user:
            side.append(
                f'<section class="sys fstec"><h4>Пользовательский уровень '
                f'модели ФСТЭК РФ</h4>'
                f'<div class="cells">{cells(user)}</div></section>')

        # --- Уровни без своего места на эталоне — чтобы ничего не пропало ---
        extra = "".join(
            f'<section class="sys kernel"><h4>'
            f'{_esc(LEVEL_NAMES.get(level, getattr(level, "name", str(level))))}'
            f'</h4><div class="cells">'
            f'{cells(decomposition.get_components_by_level(level))}</div></section>'
            for level in levels if level not in PLACED_LEVELS)
        if extra:
            side.append(extra)

        for source, target, label in decomposition.links():
            a = keys_by_identifier.get(source)
            b = keys_by_identifier.get(target)
            if a and b:
                all_links.append([a, b, label])

        # Ключи ячеек нужны и снаружи — переходы маршрутов идут между узлами
        keys_by_node[node.id] = dict(keys_by_identifier)

        nodes_html.append(
            f'<article class="node">'
            f'<h2>{_esc(node.name)} <span class="kind">{_esc(node.type)}</span></h2>'
            f'<div class="node-body">'
            f'<aside class="side">{"".join(side)}</aside>'
            f'<div class="core"><h3>Ядро ОС{_esc(os_title)}</h3>'
            f'<div class="row top">{hardware_io}{exchange}</div>'
            f'<div class="row kernels">{kernel_html}</div>'
            f'{forming}'
            f'</div></div></article>')

    # Граф для пути до любого компонента: вершины — номерами, у вершины
    # с плиткой на схеме — ключ плитки, у прочих — подпись для списка шагов
    graph = overlays.get("graph") or {}
    index = {vid: i for i, vid in enumerate(graph.get("order") or [])}
    page_graph = {}
    if index:
        def cell_of(vid):
            node_id, ident = (graph.get("where") or {}).get(vid, ["", ""])
            return keys_by_node.get(node_id, {}).get(ident, "")
        cell_keys = [cell_of(vid) for vid in graph["order"]]
        page_graph = {
            "k": cell_keys,
            "a": [[index[t] for t in (graph.get("adjacency") or {}).get(vid, [])
                   if t in index] for vid in graph["order"]],
            "lb": {str(i): (graph.get("labels") or {}).get(vid, "")
                   for i, vid in enumerate(graph["order"]) if not cell_keys[i]},
            "blk": {origin: [index[v] for v in vids if v in index]
                    for origin, vids in (graph.get("blocked") or {}).items()},
        }

    # Наложения по точкам входа — с ключами ячеек этой страницы
    page_overlays = {}
    fw_by_origin: Dict[str, dict] = {}
    entries = []
    for entry in overlays.get("entries") or []:
        entry_id = entry["id"]
        source = overlays["overlays"].get(entry_id)
        if source is None:
            continue
        entry_key = keys_by_node.get(entry.get("node", ""), {}).get(
            entry.get("ident", ""), "")
        item = _page_overlay(source, keys_by_node, entry_key, index)
        item["wi"] = index.get(entry_id, -1)
        # Закрытые экраном узлы зависят только от узла-источника — одна
        # запись на источник, а не копия у каждой точки входа
        if index:
            fw_by_origin.setdefault(item["o"], item.pop("fw"))
        page_overlays[entry_id] = item
        entries.append([entry_id, entry.get("title") or "точка входа ω"])
    default = overlays.get("default") or (entries[0][0] if entries else "")

    stats = (f"узлов {len(nodes_html)} · компонентов {counter} · "
             f"связей {len(all_links)}")

    picker = ""
    if len(entries) > 1:
        picker = ('<label for="entry">Точка входа ω:</label>'
                  '<select id="entry"></select>')

    return _PAGE.format(
        title=_esc(title), stats=_esc(stats), picker=picker,
        nodes="".join(nodes_html),
        data=script_json(details),
        links=script_json(all_links),
        overlays=script_json({"entries": entries, "default": default,
                              "o": page_overlays,
                              # имена и порядок узлов — для сводки экрана
                              "nm": {n.id: n.name for n in board.nodes},
                              "nord": [n.id for n in board.nodes],
                              # граф топологии — путь до любого компонента
                              "g": page_graph,
                              "fwo": fw_by_origin}),
        fw_css=FW_PANEL_CSS, fw_js=FW_PANEL_JS, script_body=SCRIPT_BODY)


# Сценарий страницы: выделение маршрута χ и связей компонента, карточка,
# наложение выбранной точки входа. Вставляется в _PAGE через .format(),
# поэтому фигурные скобки здесь одинарные.
SCRIPT_BODY = r"""
const card = document.getElementById('card');
function esc(t){ const d=document.createElement('div'); d.textContent=t;
  return d.innerHTML; }
const cellOf = key => document.querySelector('.cell[data-id="'+key+'"]');
const sheet = document.getElementById('sheet');
const wires = document.getElementById('wires');
const routeSvg = document.getElementById('routes');
const NS2 = 'http://www.w3.org/2000/svg';
/* Граф топологии (OV.g): вершины номерами, у вершины с плиткой — ключ
   плитки. По нему страница сама пускает волну от точки входа и строит путь
   угрозы до любого компонента — тем же обходом в ширину, что
   models.wave.propagate, поэтому путь до компонента на маршруте χ совпадает
   с маршрутом. Без графа (старое наложение) соседи берутся из связей ЭМВОС. */
const G2 = (OV.g && OV.g.k) ? OV.g : null;
const idxOf = {};
const OUTS = {}, INS = {};
if(G2){
  G2.k.forEach((k, i)=>{ if(k) idxOf[k]=i; });
  G2.a.forEach((list, i)=>{ const a=G2.k[i]; if(!a) return;
    list.forEach(j=>{ const b=G2.k[j]; if(!b || b===a) return;
      (OUTS[a]=OUTS[a]||[]).push(b); (INS[b]=INS[b]||[]).push(a); }); });
} else {
  LINKS.forEach(([a, b])=>{ (OUTS[a]=OUTS[a]||[]).push(b); (INS[b]=INS[b]||[]).push(a); });
}
for(const k in OUTS) OUTS[k]=[...new Set(OUTS[k])];
for(const k in INS) INS[k]=[...new Set(INS[k])];

let current = {w:'', m:{}, x:[], r:[], s:[], fw:{}, o:''};
let alphaOf = {};
let CROSS = [];
let selectedCell = null;
/* Выделение: маршрут χ (номер в current.r), путь от ω до компонента вне
   маршрутов χ (pathRoute) или — если до компонента волна не доходит — его
   соседи (aloneOf) */
let activeRoute = -1;
let pathRoute = null;
let aloneOf = null;
let wave = null;
const PATH_COLOUR = '#0F766E';

function plural(n, one, few, many){ const t=n%100, d=n%10;
  return n+' '+((t>=11&&t<=14)?many:(d===1?one:((d>=2&&d<=4)?few:many))); }
const stepsWord = n=>plural(n, 'шаг', 'шага', 'шагов');
const stagesWord = n=>plural(n, 'этап', 'этапа', 'этапов');
/* Волна от точки входа текущего наложения: номер фронта и первый
   предшественник у каждой вершины (как restore_route без выбора) */
function computeWave(){
  if(!G2) return null;
  const n=G2.k.length, dist=new Int32Array(n).fill(-1), pred=new Int32Array(n).fill(-1);
  const blocked=new Set((G2.blk||{})[current.o]||[]);
  const s=current.wi;
  if(s===undefined || s<0 || blocked.has(s)) return {dist:dist, pred:pred, blocked:blocked};
  dist[s]=0;
  const queue=[s];
  for(let h=0; h<queue.length; h++){
    const v=queue[h];
    for(const t of G2.a[v]){
      if(blocked.has(t)) continue;
      if(dist[t]<0){ dist[t]=dist[v]+1; pred[t]=v; queue.push(t); }
    }
  }
  return {dist:dist, pred:pred, blocked:blocked};
}
function stepLabel(i){
  const k=G2.k[i];
  if(k){ const it=D[k]||{}; return (it.nn||'')+' · '+(it.n||''); }
  return (G2.lb||{})[String(i)] || '';
}
/* Путь угрозы от ω до компонента: [[ключ плитки или '', подпись], …] */
function pathTo(key){
  if(!wave || !(key in idxOf)) return null;
  let i=idxOf[key];
  if(wave.dist[i]<0) return null;
  const out=[];
  while(i>=0){ out.push([G2.k[i]||'', stepLabel(i)]); i=wave.pred[i]; }
  return out.reverse();
}
/* Почему до компонента не дойти: экран или нет связи */
function whyUnreachable(key){
  if(!G2) return '';
  if(!(key in idxOf)) return 'компонента нет в графе маршрутов';
  if(current.wi===undefined || current.wi<0) return 'точка входа не выбрана';
  const nid=(D[key]||{}).nn;
  if(wave && wave.blocked.has(idxOf[key])){
    const node=Object.keys(OV.nm).find(id=>OV.nm[id]===nid);
    const why=node && current.fw[node] ? ' ('+current.fw[node]+')' : '';
    return 'узел «'+nid+'» закрыт межсетевым экраном — экран не пропускает к нему '+
      'трафик от точки входа'+why;
  }
  return 'от точки входа ω до этого компонента нет ни одной цепочки связей';
}

function routesThrough(key){
  const out=[];
  current.r.forEach((r, i)=>{ if((r.p||[]).some(s=>s[0]===key)) out.push(i); });
  return out;
}

/* ---------- раскрывающиеся разделы панели ---------- */
/* Сведения о компоненте, список маршрутов и вектор ККА свёрнуты: панель
   показывает главное — что нарисовано на схеме. Раскрытый раздел остаётся
   раскрытым при выборе следующего компонента (до перезагрузки страницы). */
const FOLD = {legend:true, guide:true, info:false, routes:false, kka:false};
function fold(name, title, badge, body){
  return '<details class="fold" data-fold="'+name+'"'+(FOLD[name]?' open':'')+'>'+
    '<summary><span class="ftitle">'+title+'</span>'+(badge||'')+
    '<span class="ftoggle"></span></summary><div class="fbody">'+body+'</div></details>';
}
function bindFolds(root){
  root.querySelectorAll('details.fold').forEach(d=>d.addEventListener('toggle', ()=>{
    FOLD[d.dataset.fold]=d.open; }));
}
const badge = (text, cls)=>'<span class="fbadge'+(cls?' '+cls:'')+'">'+esc(text)+'</span>';

/* ---------- что означают пометки на схеме ---------- */
/* Образцы рисуются теми же цветами и формами, что и на схеме: линия
   маршрута с номерами шагов, пунктирные рамки соседей со значками */
function lineSwatch(colour, last){
  const num=(x, t)=>'<circle cx="'+x+'" cy="12" r="9" fill="'+colour+'" stroke="#fff" '+
    'stroke-width="2"/><text x="'+x+'" y="16.5" text-anchor="middle" fill="#fff" '+
    'font-size="11" font-weight="700">'+t+'</text>';
  return '<svg class="sw-line" viewBox="0 0 66 24" width="66" height="24">'+
    '<path d="M10 12 H56" stroke="'+colour+'" stroke-width="3.2" stroke-linecap="round"/>'+
    num(11, 'ω')+num(55, last||'1')+'</svg>';
}
function boxSwatch(kind){
  const sign = {out:'→', in:'←', both:'↔'}[kind];
  return '<span class="sw-box nb-'+kind+'">'+(sign ? '<i class="sw-mark '+kind+'">'+sign+'</i>' : '')+'</span>';
}
function legendRow(swatch, text){
  return '<li><span class="sw">'+swatch+'</span><span>'+text+'</span></li>';
}
function legendFor(mode, key, nextCount){
  const rows = [];
  if(mode==='route'){
    const r = current.r[activeRoute] || {};
    const n = (r.name||'χ').replace('χ', '');
    rows.push(legendRow(lineSwatch(r.colour||PATH_COLOUR, '1'),
      '<b>Цветная линия с номерами</b> — маршрут угрозы '+esc(r.name||'')+'. Угроза '+
      'попадает в сеть в точке <b>ω</b> (точка входа — например, порт, подключённый '+
      'к Интернету) и идёт по номерам: ω → 1 → 2 → 3… Каждый номер — один переход '+
      'от компонента к компоненту.'));
    rows.push(legendRow('<span class="sw-chi">(χ'+esc(n)+'.5)</span>',
      '<b>Красная пометка χ'+esc(n)+'.5</b> в плитке — компонент стоит на маршруте '+
      '№'+esc(n)+', это его 5-й шаг. Несколько пометок у одной плитки — через неё '+
      'проходят несколько маршрутов.'));
  } else if(mode==='path'){
    const steps = pathRoute ? pathRoute.p.length-1 : 1;
    rows.push(legendRow(lineSwatch(PATH_COLOUR, String(steps)),
      '<b>Зелёная линия с номерами</b> — путь угрозы до выбранного компонента. '+
      'Угроза попадает в сеть в точке <b>ω</b> (точка входа — например, порт, '+
      'подключённый к Интернету) и идёт по номерам: ω → 1 → 2 → 3… Последний '+
      'номер — сам выбранный компонент.'));
    if(nextCount)
      rows.push(legendRow(boxSwatch('out'),
        '<b>Синяя пунктирная рамка и синий кружок →</b> — куда угроза сможет '+
        'пойти <b>дальше</b>, если захватит выбранный компонент. Сейчас эти '+
        'компоненты ещё не на пути — это следующий возможный шаг.'));
  } else {
    const g = neighbourGroups(key);
    rows.push(legendRow('<span class="sw-box sel"></span>',
      '<b>Сплошная рамка</b> — выбранный компонент. Линии пути нет: угроза до него '+
      'не доходит.'));
    if(g.both.length) rows.push(legendRow(boxSwatch('both'),
      '<b>Тёмная пунктирная рамка и кружок ↔</b> — с этим компонентом выбранный '+
      'обменивается данными в обе стороны: угроза могла бы перейти и туда, и оттуда.'));
    if(g.out.length) rows.push(legendRow(boxSwatch('out'),
      '<b>Синяя пунктирная рамка и кружок →</b> — выбранный компонент передаёт сюда '+
      'данные. Окажись угроза в выбранном компоненте, она могла бы перейти сюда.'));
    if(g.in.length) rows.push(legendRow(boxSwatch('in'),
      '<b>Фиолетовая пунктирная рамка и кружок ←</b> — отсюда данные приходят в '+
      'выбранный компонент. Окажись угроза здесь, она могла бы перейти в выбранный.'));
  }
  return fold('legend', 'Что означают пометки на схеме', '',
    '<ul class="legend">'+rows.join('')+'</ul>');
}
/* Пока ничего не выбрано — как вообще читать схему */
function guideCard(){
  return '<p class="stats">Щёлкните компонент схемы — на ней появится путь угрозы до него</p>'+
    fold('guide', 'Как читать схему', '', '<ul class="legend">'+
    legendRow('<span class="sw-box"></span>',
      '<b>Плитка</b> — компонент узла: порт, протокол, драйвер, программа. '+
      'Пунктирная рамка вокруг плиток — узел сети (компьютер, сервер, коммутатор).')+
    legendRow('<svg class="sw-line" viewBox="0 0 66 24" width="66" height="24">'+
      '<path d="M4 12 H60" stroke="#6B7280" stroke-width="1.6" opacity=".7"/></svg>',
      '<b>Серые линии</b> — связи между компонентами. По ним передаются данные, '+
      'а значит, может перейти и угроза.')+
    legendRow('<span class="sw-om">(ω)</span>',
      '<b>ω</b> — точка входа: место, через которое угроза попадает в сеть. '+
      'Выбирается в списке «Точка входа ω» вверху страницы.')+
    legendRow('<span class="sw-chi">(χ1.5)</span>',
      '<b>Красная пометка χ1.5</b> — компонент стоит на маршруте угрозы №1, '+
      'это его 5-й шаг. Маршруты χ ведут от точки входа к целям атаки.')+
    legendRow('<b class="alpha" style="background:#D97706">α1</b>',
      '<b>Цветной кружок α1…α4</b> — цель этапа атаки. Что это за этапы — в рамке '+
      '«Этапы компьютерной атаки» в начале схемы.')+
    legendRow('<span class="sw-box vuln"></span>',
      '<b>Красная рамка плитки</b> — у компонента найдены уязвимости (CVE).')+
    '</ul>');
}

function resetCard(){
  document.querySelectorAll('.cell.sel').forEach(c=>c.classList.remove('sel'));
  card.innerHTML = guideCard();
  bindFolds(card);
}

/* ---------- карточка компонента ---------- */
function showCard(key){
  const item = D[key] || {};
  const rows = [['Узел', item.nn], ['Наименование', item.n],
    ['Идентификатор', item.i], ['Уровень', item.l], ['Тип', item.t],
    ['Почему на схеме', item.o]];
  if(item.d) rows.push(['Описание', item.d]);
  if(current.w===key) rows.push(['Точка входа', 'ω — отсюда считаются маршруты']);
  const marks = current.m[key] || [];
  if(marks.length) rows.push(['Маркеры χ', marks.join(' ')]);
  const st = alphaOf[key];
  if(st){
    rows.push(['Этап атаки', 'α'+st.n+' · '+st.name
      + (st.cwe ? ' · '+st.cwe : '') + (st.cve ? ' · '+st.cve : '')]);
    if(st.capec) rows.push(['Цепочка CAPEC', st.capec]);
  }
  const cves = item.cve || [];
  rows.push(['CVE', cves.length ? cves.join(', ') : 'не найдено']);
  const info = fold('info', 'Сведения о компоненте',
    cves.length ? badge('CVE: '+cves.length, 'red') : '',
    '<dl>'+rows.filter(r=>r[1])
      .map(r=>'<dt>'+esc(r[0])+'</dt><dd>'+esc(String(r[1]))+'</dd>').join('')+'</dl>');

  /* Заголовок: что выбрано и где оно */
  const head = '<div class="cname">'+esc(item.n||key)+'</div>'+
    '<div class="cmeta">'+esc([item.nn, item.l].filter(Boolean).join(' · '))+'</div>';

  /* Что показано на схеме — простыми словами, вверху карточки */
  const through = routesThrough(key);
  let lead = '', near = '', mode;
  if(through.length){
    mode = 'route';
    const r = current.r[activeRoute] || current.r[through[0]];
    lead = '<div class="explain">Через этот компонент проходит <b>маршрут угрозы '+
      esc(r.name)+'</b> — путь, по которому атака может дойти до одной из своих '+
      'целей. На схеме маршрут нарисован целиком.'+
      (through.length>1 ? ' Через компонент проходят '+plural(through.length,
        'маршрут', 'маршрута', 'маршрутов')+' — переключайте их кнопками ниже.' : '')+
      '</div>';
    near += '<dt>Маршруты угрозы через компонент · '+through.length+'</dt><dd class="chips">' +
      through.map(i=>{ const r=current.r[i];
        return '<button class="rchip'+(i===activeRoute?' on':'')+'" data-r="'+i+
          '" style="--rc:'+r.colour+'">'+esc(r.name)+'</button>'; }).join('') +
      '</dd>';
  } else if(pathRoute && pathRoute.key===key){
    mode = 'path';
    const steps=pathRoute.p.length-1;
    lead = '<div class="explain">Ни один маршрут χ через этот компонент не '+
      'проходит — маршруты χ ведут к главным целям атаки. Но угроза <b>может '+
      'добраться и сюда</b>: на схеме показан <b>путь угрозы до него</b> — '+
      stepsWord(steps)+' от точки входа ω.</div>';
  } else {
    mode = 'alone';
    lead = '<div class="explain warn">Угроза от выбранной точки входа сюда <b>не '+
      'доходит</b>. Причина: '+esc(whyUnreachable(key))+'. Поэтому пути на схеме '+
      'нет — вместо него отмечены соседи компонента, то есть с кем он связан.</div>';
  }
  /* Соседи: «дальше» — без шагов уже пройденного пути (назад не считаем) */
  const onPath = new Set(pathRoute && pathRoute.key===key ? pathRoute.p.map(s=>s[0]) : []);
  const outs=(OUTS[key]||[]).filter(k=>!onPath.has(k)), ins=INS[key]||[];
  const chips=(list, cls)=>list.map(k=>'<button class="nchip '+cls+'" data-k="'+k+'">'+
    esc((D[k]||{}).n||k)+'</button>').join('');
  if(!through.length && pathRoute && pathRoute.key===key){
    if(outs.length)
      near += '<dt>→ Куда угроза может пойти дальше · '+outs.length+'</dt><dd class="chips">'+
        chips(outs, 'out')+'</dd>';
  } else if(!through.length){
    /* Обмен в обе стороны — одним списком, а не дважды */
    const g = neighbourGroups(key);
    if(g.both.length)
      near += '<dt>↔ Связь в обе стороны · '+g.both.length+'</dt><dd class="chips">'+
        chips(g.both, 'both')+'</dd>';
    if(g.out.length)
      near += '<dt>→ Отсюда угроза могла бы уйти к ним · '+g.out.length+'</dt><dd class="chips">'+
        chips(g.out, 'out')+'</dd>';
    if(g.in.length)
      near += '<dt>← От них угроза могла бы прийти сюда · '+g.in.length+'</dt><dd class="chips">'+
        chips(g.in, 'in')+'</dd>';
  }
  if(!through.length && !(OUTS[key]||[]).length && !ins.length)
    near += '<dt>Связи</dt><dd class="stats">связей с другими компонентами нет</dd>';
  if(near) near += '<dd class="stats nhint">щелчок по названию — перейти к компоненту</dd>';
  card.innerHTML = head + lead + legendFor(mode, key, outs.length) +
    (near ? '<dl class="near">'+near+'</dl>' : '') + info;
  bindFolds(card);
  card.querySelectorAll('.rchip').forEach(b=>b.onclick=()=>{
    showRoute(Number(b.dataset.r), false); });
  /* Сосед в карточке — щелчок выбирает его и прокручивает к нему */
  card.querySelectorAll('.nchip').forEach(b=>b.onclick=()=>{
    const cell=cellOf(b.dataset.k);
    selectCell(b.dataset.k);
    if(cell) cell.scrollIntoView({block:'center', behavior:'smooth'});
  });
}

document.querySelectorAll('.cell').forEach(cell=>{
  cell.addEventListener('click', ev=>{
    ev.stopPropagation();
    selectCell(cell.dataset.id);
  });
});

function selectCell(key){
  document.querySelectorAll('.cell.sel').forEach(c=>c.classList.remove('sel'));
  const cell = cellOf(key);
  if(cell) cell.classList.add('sel');
  selectedCell = key;
  const through = routesThrough(key);
  if(through.length){
    /* Уже выбранный маршрут оставляем, если он проходит через компонент */
    showRoute(through.indexOf(activeRoute)>=0 ? activeRoute : through[0], false);
  } else {
    const path = pathTo(key);
    if(path) showPath(key, path);
    else showAlone(key);
  }
  showCard(key);
}

/* ---------- наложение выбранной точки входа ---------- */
function renderLegend(){
  const box = document.getElementById('legend');
  if(!current.s.length){ box.innerHTML=''; return; }
  /* Легенда этапов ККА — на эталоне она стоит в левом верхнем углу листа */
  box.innerHTML = '<aside class="legend-capec"><h4>Этапы компьютерной атаки</h4><ol>'
    + current.s.map(st=>'<li><b class="alpha" style="background:'+st.colour+'">α'+
        st.n+'</b><span class="capec">'+esc(st.capec)+'</span>'+
        '<span class="what'+(st.target?'':' na')+'">'+esc(st.name)+
        (st.target ? ' → '+esc(st.target) : ' → этап не реализуется')+
        '</span></li>').join('')
    + '</ol><p class="note">CAPEC — приём атаки от общего к частному, '
    + 'CWE — класс слабости, CVE — конкретная уязвимость</p></aside>';
}

/* Шаги маршрута: имя узла — заголовком группы, а не в каждой строке */
function stepsList(p, colour){
  let prev = null, out = '';
  p.forEach((s, k)=>{
    const label = String(s[1]||''), at = label.indexOf(' · ');
    const node = at>=0 ? label.slice(0, at) : '';
    const name = at>=0 ? label.slice(at+3) : label;
    if(node && node!==prev) out += '<li class="snode">'+esc(node)+'</li>';
    prev = node;
    out += '<li class="step'+(s[0]?'':' off')+'" data-k="'+(s[0]||'')+'">'+
      '<span class="stepno" style="background:'+colour+'">'+(k?k:'ω')+'</span>'+
      esc(name)+'</li>';
  });
  return '<ol class="steps">' + out + '</ol>';
}

function routeHead(r, extra){
  return '<div class="rhead"><span class="dot" style="background:'+r.colour+'"></span><b>'+
    esc(r.name)+'</b> — '+esc(r.text)+(extra||'')+'</div>';
}

function renderRoutes(){
  const box = document.getElementById('routes-box');
  let out = '';
  /* Что нарисовано на схеме — всегда раскрыто, по шагам */
  if(pathRoute){
    out += '<h3>Путь угрозы до компонента</h3><div class="ritem on path">'+
      '<div class="rhead"><span class="dot" style="background:'+PATH_COLOUR+'"></span>'+
      '<b>ω → '+esc((D[pathRoute.key]||{}).n||'')+'</b> — '+
      stepsWord(pathRoute.p.length-1)+'</div>'+stepsList(pathRoute.p, PATH_COLOUR)+'</div>';
  }
  if(activeRoute>=0 && current.r[activeRoute]){
    const r = current.r[activeRoute];
    out += '<h3>Маршрут на схеме</h3><div class="ritem on shown" data-r="'+activeRoute+'">'+
      routeHead(r, '<span class="rclose" title="Снять выделение">✕</span>')+
      stepsList(r.p||[], r.colour)+'</div>';
  }
  if(current.r.length){
    out += fold('routes', 'Маршруты УБИ', badge(String(current.r.length)),
      '<p class="stats hint">щёлкните маршрут — он подсветится на схеме по шагам</p>'+
      '<ol class="routes">' + current.r.map((r, i)=>
        '<li class="ritem'+(i===activeRoute?' on':'')+'" data-r="'+i+'">'+routeHead(r)+'</li>'
      ).join('') + '</ol>');
  }
  if(current.s.length){
    const done = current.s.filter(st=>st.target).length;
    out += fold('kka', 'Вектор ККА',
      badge(done===current.s.length ? stagesWord(done)
              : done+' из '+plural(current.s.length, 'этапа', 'этапов', 'этапов'),
            done===current.s.length ? '' : 'amber'),
      '<ol class="stages">' + current.s.map(st=>
      '<li><b class="alpha" style="background:'+st.colour+'">α'+st.n+'</b> '+
      esc(st.name)+'<div class="sub">'+esc(st.capec)+'</div>'+
      (st.target
        ? '<div class="sub">цель: '+esc(st.target)+(st.steps?' · '+esc(st.steps):'')+'</div>'
        : '<div class="sub'+(/межсетевым экраном/.test(st.note||'')?' fwnote':'')+'">'+
          esc(st.note||'')+'</div>')+
      (st.cwe ? '<div class="sub">'+esc(st.cwe)+(st.cve?' · '+esc(st.cve):'')+'</div>' : '')+
      (st.foothold ? '<div class="sub">цель — тупик, следующий этап начинается с «'+
        esc(st.foothold)+'» того же узла</div>' : '')+
      '</li>').join('') + '</ol>');
  }
  box.innerHTML = out;
  bindFolds(box);
  box.querySelectorAll('.ritem[data-r] .rhead').forEach(h=>h.onclick=()=>{
    const i = Number(h.parentElement.dataset.r);
    if(i===activeRoute) clearSelection();
    else showRoute(i, true);
  });
  box.querySelectorAll('.step').forEach(s=>s.onclick=ev=>{
    ev.stopPropagation();
    const key = s.dataset.k;
    if(!key) return;
    const cell = cellOf(key);
    if(cell){ cell.scrollIntoView({block:'center', behavior:'smooth'});
      cell.classList.remove('flash'); void cell.offsetWidth; cell.classList.add('flash'); }
  });
}

function applyOverlay(id){
  current = OV.o[id] || {w:'', m:{}, x:[], r:[], s:[], fw:{}, o:''};
  /* Экран — общий для точек входа с одним узлом-источником; шаги
     маршрутов — номерами вершин графа, подписи берутся из графа */
  if(!current.fw) current.fw = (OV.fwo || {})[current.o] || {};
  current.r.forEach(r=>{ if(!r.p && r.pi && G2) r.p = r.pi.map(i=>[G2.k[i]||'', stepLabel(i)]); });
  activeRoute = -1; pathRoute = null; aloneOf = null;
  wave = computeWave();
  document.querySelectorAll('.cell').forEach(cell=>{
    cell.classList.remove('chi', 'target', 'omega');
    cell.querySelector('.mk').innerHTML='';
    const a=cell.querySelector('.alpha'), ad=cell.querySelector('.alpha-detail');
    a.hidden=true; a.textContent=''; a.removeAttribute('style'); a.removeAttribute('title');
    ad.hidden=true; ad.textContent=''; ad.removeAttribute('style');
  });
  /* Точка входа — ω, маршруты — χN.k на компонентах, где они проходят */
  const entryCell = current.w ? cellOf(current.w) : null;
  if(entryCell){ entryCell.classList.add('omega');
    entryCell.querySelector('.mk').innerHTML='<i class="om">(ω)</i>'; }
  for(const key in current.m){
    const cell=cellOf(key);
    if(!cell) continue;
    cell.classList.add('chi');
    cell.querySelector('.mk').innerHTML += current.m[key]
      .map(m=>'<i>('+esc(m)+')</i>').join('');
  }
  /* Цель этапа ККА — цветной кружок α, как на эталоне; под ней класс
     слабости и уязвимость: «ICMP (CWE-200)» */
  alphaOf = {};
  current.s.forEach(st=>{
    if(!st.key) return;
    alphaOf[st.key]=st;
    const cell=cellOf(st.key);
    if(!cell) return;
    cell.classList.add('target');
    const a=cell.querySelector('.alpha'), ad=cell.querySelector('.alpha-detail');
    a.hidden=false; a.style.background=st.colour; a.textContent='α'+st.n;
    a.title=st.name;
    const detail=[st.cwe, st.cve].filter(Boolean).join(' · ');
    if(detail){ ad.hidden=false; ad.style.color=st.colour; ad.textContent=detail; }
  });
  CROSS = current.x;
  document.getElementById('xstat').textContent = CROSS.length
    ? ' · переходов между узлами '+CROSS.length : '';
  /* Межсетевой экран: одна строка-сводка, список по правилам — по щелчку */
  const fw=document.getElementById('fw');
  const panel = fwPanel(current.fw, OV.nord, OV.nm, OV.nm[current.o] || current.o);
  fw.hidden=!panel;
  fw.innerHTML=panel;
  renderLegend(); renderRoutes();
  drawWires();
  if(selectedCell) selectCell(selectedCell); else paint();
}

/* ---------- геометрия ---------- */
function box(el){
  const b = sheet.getBoundingClientRect(), r = el.getBoundingClientRect();
  return {l:r.left-b.left+sheet.scrollLeft, t:r.top-b.top+sheet.scrollTop,
          r:r.right-b.left+sheet.scrollLeft, b:r.bottom-b.top+sheet.scrollTop};
}
function nodeOfCell(el){ return el.closest('.node'); }

/* Отрезок маршрута между двумя компонентами — ортогональный:
   цель правее — выходим справа и входим слева, вертикаль у самой цели;
   цель левее — наоборот; цель в той же колонке — скобка справа;
   другой узел — через поле слева от рамок узлов. */
function segment(A, B, otherNode, k){
  /* Выход — чуть ниже середины компонента, вход — чуть выше: линии,
     которые входят в компонент и выходят из него с одной стороны,
     идут рядом, а не сливаются в одну */
  let ay=(A.t+A.b)/2, by=(B.t+B.b)/2;
  if(otherNode || Math.abs(ay-by) >= 2){ ay += 5; by -= 5; }
  if(otherNode){
    const gx = 5 + (k%3)*4;
    return 'M'+A.l+','+ay+' H'+gx+' V'+by+' H'+(B.l-2);
  }
  if(B.l >= A.r+6){
    if(ay === by) return 'M'+A.r+','+ay+' H'+(B.l-2);
    const x = Math.max(A.r+8, B.l-14);
    return 'M'+A.r+','+ay+' H'+x+' V'+by+' H'+(B.l-2);
  }
  if(B.r <= A.l-6){
    if(ay === by) return 'M'+A.l+','+ay+' H'+(B.r+2);
    const x = Math.min(A.l-8, B.r+14);
    return 'M'+A.l+','+ay+' H'+x+' V'+by+' H'+(B.r+2);
  }
  /* Та же колонка: вниз — скобкой справа, вверх — скобкой слева,
     чтобы соседние шаги «туда и обратно» не сливались в одну линию */
  if(by >= ay){
    const x = Math.max(A.r, B.r) + 14 + (k%2)*5;
    return 'M'+A.r+','+ay+' H'+x+' V'+by+' H'+(B.r+2);
  }
  const x = Math.min(A.l, B.l) - 14 - (k%2)*5;
  return 'M'+A.l+','+ay+' H'+x+' V'+by+' H'+(B.l-2);
}

/* ---------- обычные связи между компонентами ---------- */
/* Линии строятся после раскладки: где именно оказался блок, знает только
   браузер. */
const wireOut = new Map(), wireIn = new Map();

function drawWires(){
  wires.replaceChildren();
  wireOut.clear(); wireIn.clear();
  const base = sheet.getBoundingClientRect();
  const lanes = {};
  LINKS.forEach(([from, to, label])=>{
    const a = cellOf(from);
    const b = cellOf(to);
    if(!a || !b) return;
    const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
    const ax = ra.right - base.left + sheet.scrollLeft;
    const ay = ra.top + ra.height/2 - base.top + sheet.scrollTop;
    const bx = rb.left - base.left + sheet.scrollLeft;
    const by = rb.top + rb.height/2 - base.top + sheet.scrollTop;

    /* Канал между блоками: соседние линии разводим, чтобы не сливались */
    const key = Math.round(Math.min(ax, bx) / 40);
    lanes[key] = (lanes[key] || 0) + 1;
    const shift = ((lanes[key] % 5) - 2) * 4;

    let d;
    if(Math.abs(ay - by) < 3){
      d = 'M'+ax+','+ay+' L'+bx+','+by;
    } else {
      const mid = (bx > ax) ? (ax + bx)/2 + shift : Math.max(ax, bx) + 26 + shift;
      d = 'M'+ax+','+ay+' L'+mid+','+ay+' L'+mid+','+by+' L'+bx+','+by;
    }
    const path = document.createElementNS(NS2, 'path');
    path.setAttribute('d', d);
    path.setAttribute('class', 'base');
    path.setAttribute('marker-end', 'url(#tip)');
    const title = document.createElementNS(NS2, 'title');
    title.textContent = label;
    path.appendChild(title);
    wires.appendChild(path);
    if(!wireOut.has(from)) wireOut.set(from, []);
    wireOut.get(from).push(path);
    if(!wireIn.has(to)) wireIn.set(to, []);
    wireIn.get(to).push(path);
  });
  /* Переходы между узлами: рисуем поверх обычных связей и своим цветом,
     чтобы было видно, где угроза уходит из одного узла в другой */
  CROSS.forEach(([from, to, label, colour])=>{
    const a = cellOf(from);
    const b = cellOf(to);
    if(!a || !b) return;
    const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
    const ax = ra.left - base.left + sheet.scrollLeft;
    const ay = ra.top + ra.height/2 - base.top + sheet.scrollTop;
    const bx = rb.left - base.left + sheet.scrollLeft;
    const by = rb.top + rb.height/2 - base.top + sheet.scrollTop;
    const out = Math.min(ax, bx) - 34;
    const d = 'M'+ax+','+ay+' L'+out+','+ay+' L'+out+','+by+' L'+bx+','+by;
    const path = document.createElementNS(NS2, 'path');
    path.setAttribute('d', d);
    path.setAttribute('stroke', colour);
    path.setAttribute('class', 'cross');
    const title = document.createElementNS(NS2, 'title');
    title.textContent = label + ': переход в другой узел';
    path.appendChild(title);
    wires.appendChild(path);
  });

  const defs = document.createElementNS(NS2, 'defs');
  defs.innerHTML = arrow('tip', '#6B7280') + arrow('tip-out', '#2563EB') +
                   arrow('tip-in', '#9333EA');
  wires.prepend(defs);
}

function arrow(id, colour){
  return '<marker id="'+id+'" viewBox="0 0 10 10" refX="9" refY="5"' +
    ' markerWidth="6" markerHeight="6" orient="auto-start-reverse">' +
    '<path d="M0,1 L9,5 L0,9 z" fill="'+colour+'"/></marker>';
}

/* ---------- выделение ---------- */
function showPath(key, path){
  activeRoute = -1; aloneOf = null;
  pathRoute = {key:key, p:path, colour:PATH_COLOUR};
  paint(); renderRoutes();
}

function showAlone(key){
  activeRoute = -1; pathRoute = null;
  aloneOf = key;
  paint(); renderRoutes();
}

function showRoute(i, scroll){
  activeRoute = i;
  pathRoute = null; aloneOf = null;
  paint();
  renderRoutes();
  if(selectedCell) showCard(selectedCell);
  const r = current.r[i];
  if(scroll && r){
    const first = (r.p||[]).find(s=>s[0] && cellOf(s[0]));
    if(first) cellOf(first[0]).scrollIntoView({block:'center', behavior:'smooth'});
  }
}

function clearSelection(){
  activeRoute = -1; pathRoute = null; aloneOf = null; selectedCell = null;
  document.querySelectorAll('.cell.sel').forEach(c=>c.classList.remove('sel'));
  resetCard();
  paint(); renderRoutes();
}

function neighbourGroups(key){
  const outs = new Set(OUTS[key]||[]), ins = new Set(INS[key]||[]);
  return {both: [...outs].filter(k=>ins.has(k)),
          out: [...outs].filter(k=>!ins.has(k)),
          in: [...ins].filter(k=>!outs.has(k))};
}

/* Значок соседа в правом верхнем углу плитки: → куда, ← откуда, ↔ обе */
function neighbourMark(layer, el, kind){
  const A = box(el);
  el.classList.add('nb-'+kind);
  const g = document.createElementNS(NS2, 'g');
  g.setAttribute('class', 'nbmark '+kind);
  const c = document.createElementNS(NS2, 'circle');
  c.setAttribute('cx', A.r-1); c.setAttribute('cy', A.t+1); c.setAttribute('r', 9);
  const t = document.createElementNS(NS2, 'text');
  t.setAttribute('x', A.r-1); t.setAttribute('y', A.t+5);
  t.textContent = kind==='out' ? '→' : (kind==='in' ? '←' : '↔');
  g.append(c, t);
  layer.appendChild(g);
}

/* Перерисовка выделения: маршрут χ или путь до компонента — по шагам;
   соседи компонента — значками → и ← */
function paint(){
  routeSvg.replaceChildren();
  document.querySelectorAll('.cell.onroute, .cell.nb-out, .cell.nb-in, .cell.nb-both').forEach(c=>{
    c.classList.remove('onroute', 'nb-out', 'nb-in', 'nb-both'); c.style.removeProperty('--rc'); });
  const r = activeRoute>=0 ? current.r[activeRoute] : pathRoute;
  document.body.classList.toggle('route-on', !!(r || aloneOf));
  if(aloneOf){
    const layer = document.createElementNS(NS2, 'g');
    routeSvg.appendChild(layer);
    const self = cellOf(aloneOf);
    if(self){ self.classList.add('onroute'); self.style.setProperty('--rc', '#0B5D6B'); }
    const g = neighbourGroups(aloneOf);
    ['both', 'out', 'in'].forEach(kind=>g[kind].forEach(k=>{
      const el=cellOf(k); if(el) neighbourMark(layer, el, kind); }));
    return;
  }
  if(!r) return;
  const colour = r.colour;
  const steps = (r.p||[]).map((s, k)=>({key:s[0], k:k, el:s[0]?cellOf(s[0]):null}))
                         .filter(s=>s.el);
  const defs = document.createElementNS(NS2, 'defs');
  defs.innerHTML = arrow('tip-route', colour);
  routeSvg.appendChild(defs);
  const halo = document.createElementNS(NS2, 'g');
  const line = document.createElementNS(NS2, 'g');
  const marks = document.createElementNS(NS2, 'g');
  routeSvg.append(halo, line, marks);
  steps.forEach((s, n)=>{
    s.el.classList.add('onroute');
    s.el.style.setProperty('--rc', colour);
    const A = box(s.el);
    if(n){
      const prev = steps[n-1];
      const P = box(prev.el);
      const cross = nodeOfCell(prev.el)!==nodeOfCell(s.el);
      const d = segment(P, A, cross, n);
      if(cross){
        /* Переход в другой узел: линия уходит на поле слева — подписываем,
           куда она ведёт и откуда пришла, иначе на длинной схеме не понять */
        const to = (D[s.key]||{}).nn || '', from = (D[prev.key]||{}).nn || '';
        marks.appendChild(label(P.l-6, (P.t+P.b)/2-6, '→ к узлу «'+to+'» ↓', colour, 'end'));
        marks.appendChild(label(A.l-6, (A.t+A.b)/2-6, 'из узла «'+from+'»', colour, 'end'));
      }
      const h = document.createElementNS(NS2, 'path');
      h.setAttribute('d', d); h.setAttribute('class', 'halo');
      halo.appendChild(h);
      const p = document.createElementNS(NS2, 'path');
      p.setAttribute('d', d); p.setAttribute('stroke', colour);
      p.setAttribute('class', 'rline'); p.setAttribute('marker-end', 'url(#tip-route)');
      line.appendChild(p);
    }
    /* номер шага — кружок в левом верхнем углу компонента: ω, 1, 2, … */
    const g = document.createElementNS(NS2, 'g');
    g.setAttribute('class', 'stepmark');
    const c = document.createElementNS(NS2, 'circle');
    c.setAttribute('cx', A.l+1); c.setAttribute('cy', A.t+1); c.setAttribute('r', 10);
    c.setAttribute('fill', colour);
    const t = document.createElementNS(NS2, 'text');
    t.setAttribute('x', A.l+1); t.setAttribute('y', A.t+5);
    t.textContent = s.k ? String(s.k) : 'ω';
    g.append(c, t);
    marks.appendChild(g);
  });
  /* Путь до компонента: куда угроза может пойти дальше — значки → */
  if(r===pathRoute){
    const onPath = new Set(pathRoute.p.map(s=>s[0]));
    (OUTS[pathRoute.key]||[]).forEach(k=>{
      if(onPath.has(k)) return;
      const el=cellOf(k); if(el) neighbourMark(marks, el, 'out'); });
  }
}

function label(x, y, text, colour, anchor){
  const t = document.createElementNS(NS2, 'text');
  t.setAttribute('x', x); t.setAttribute('y', y);
  t.setAttribute('class', 'rlabel'); t.setAttribute('fill', colour);
  t.setAttribute('text-anchor', anchor || 'start');
  t.textContent = text;
  return t;
}

/* Шапка на узком окне переносится в две строки — панель справа встаёт
   под неё, а не уходит под шапку */
function fitHeader(){
  const h = document.querySelector('header');
  if(h) document.documentElement.style.setProperty('--head', h.offsetHeight+'px');
}
fitHeader();
window.addEventListener('resize', ()=>{ fitHeader(); drawWires(); paint(); });
document.addEventListener('keydown', e=>{ if(e.key==='Escape') clearSelection(); });
sheet.addEventListener('click', e=>{ if(!e.target.closest('.cell')) clearSelection(); });

const wiresButton = document.getElementById('wires-toggle');
wiresButton.onclick = ()=>{
  const hidden = document.body.classList.toggle('hide-wires');
  wiresButton.textContent = hidden ? 'Показать связи' : 'Скрыть связи';
};

const button = document.getElementById('chi');
button.onclick = ()=>{
  const hidden = document.body.classList.toggle('hide-chi');
  button.textContent = hidden ? 'Показать маркеры χ' : 'Скрыть маркеры χ';
};
document.getElementById('clear-sel').onclick = clearSelection;

/* ---------- точка входа ω ---------- */
/* По умолчанию — обращённая к Интернету (порт к узлу «Интернет», иначе
   WAN-порт маршрутизатора). Сменить можно здесь же: маршруты χ и вектор
   ККА посчитаны программой для каждой точки входа заранее. */
const entrySel = document.getElementById('entry');
if(entrySel){
  OV.entries.forEach(e=>{ const o=document.createElement('option');
    o.value=e[0]; o.textContent=e[1]; entrySel.appendChild(o); });
  entrySel.value = OV.default;
  entrySel.onchange = ()=>{ selectedCell = null; resetCard(); applyOverlay(entrySel.value); };
}
resetCard();
applyOverlay(OV.default);
"""


_PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
/* Схема всегда светлая: это технический чертёж, его печатают и вставляют
   в пояснительную записку. Цвета подсистем взяты с эталона «Общая схема». */
:root {{
  --paper:#FFFFFF; --ink:#111827; --muted:#4B5563; --rule:#9AA4B2;
  --io:#C5D9EC; --exchange:#DDE7C7; --forming:#F7F3D0; --kernel:#EFEFEF;
  --fstec:#F2F2F2; --core:#EFEDFA; --chi:#B91C1C;
  color-scheme:light;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--paper); color:var(--ink);
  font:13px/1.45 "Segoe UI",system-ui,sans-serif; }}
header {{ position:sticky; top:0; z-index:5; display:flex; gap:16px;
  align-items:center; flex-wrap:wrap; padding:10px 18px; background:#F7F9FB;
  border-bottom:1px solid var(--rule); }}
h1 {{ font-size:16px; margin:0; }}
.stats {{ color:var(--muted); }}
button {{ font:inherit; padding:4px 12px; cursor:pointer;
  border:1px solid var(--rule); border-radius:6px; background:#fff; }}
button:hover {{ border-color:#0B5D6B; }}
main {{ display:flex; align-items:flex-start; }}
#sheet {{ flex:1; padding:18px; overflow:auto; position:relative; }}
/* Связи рисуются поверх схемы: где стоят блоки, известно только браузеру
   после раскладки, поэтому линии строятся уже на странице */
#wires {{ position:absolute; inset:0; width:100%; height:100%;
  pointer-events:none; z-index:2; overflow:visible; }}
#wires path {{ fill:none; stroke:#6B7280; stroke-width:1.3; opacity:.6; }}
/* Связи выбранного компонента: куда он передаёт угрозу — синим, откуда
   получает — фиолетовым; остальные гаснут */
#wires path.out {{ stroke:#2563EB; stroke-width:2.6; opacity:1; }}
#wires path.in {{ stroke:#9333EA; stroke-width:2.6; opacity:1; }}
body.links-on #wires path.base:not(.out):not(.in),
body.links-on #wires path.cross {{ opacity:.08; }}
body.hide-wires #wires {{ display:none; }}
/* Маршрут χ рисуется отдельным слоем поверх компонентов: линия не
   прячется под плитками, у каждого шага — номер */
#routes {{ position:absolute; inset:0; width:100%; height:100%;
  pointer-events:none; z-index:4; overflow:visible; }}
#routes path.halo {{ fill:none; stroke:#FFFFFF; stroke-width:7.5;
  stroke-linejoin:round; stroke-linecap:round; opacity:.9; }}
#routes path.rline {{ fill:none; stroke-width:3.2; stroke-linejoin:round;
  stroke-linecap:round; }}
#routes .stepmark circle {{ stroke:#FFFFFF; stroke-width:2; }}
#routes .stepmark text {{ font:700 11px "Segoe UI",system-ui,sans-serif;
  fill:#FFFFFF; text-anchor:middle; }}
#routes text.rlabel {{ font:600 11.5px "Segoe UI",system-ui,sans-serif;
  paint-order:stroke; stroke:#FFFFFF; stroke-width:4px; stroke-linejoin:round; }}
body.route-on #wires {{ opacity:.12; }}
body.route-on .cell:not(.onroute):not(.nb-out):not(.nb-in):not(.nb-both) {{ opacity:.45; }}
.cell.nb-both {{ outline:2px dashed #475569; outline-offset:1px; }}
#routes .nbmark.both circle {{ fill:#475569; }}
/* Соседи выбранного компонента: → куда угроза идёт дальше, ← откуда */
.cell.nb-out {{ outline:2px dashed #2563EB; outline-offset:1px; }}
.cell.nb-in {{ outline:2px dashed #9333EA; outline-offset:1px; }}
#routes .nbmark circle {{ stroke:#FFFFFF; stroke-width:2; }}
#routes .nbmark.out circle {{ fill:#2563EB; }}
#routes .nbmark.in circle {{ fill:#9333EA; }}
#routes .nbmark text {{ font:700 12px "Segoe UI",system-ui,sans-serif;
  fill:#FFFFFF; text-anchor:middle; }}
.cell.onroute {{ outline:2.5px solid var(--rc); outline-offset:1px; }}
.cell.flash {{ animation:flash 1.3s ease 1; }}
@keyframes flash {{ 0%, 100% {{ box-shadow:none; }}
  30% {{ box-shadow:0 0 0 7px rgba(11,93,107,.35); }} }}
.cell {{ position:relative; z-index:3; }}
/* Панель справа: крупный шрифт — её читают, а не разглядывают */
aside#info {{ position:sticky; top:var(--head, 49px); flex:none;
  width:clamp(340px, 27vw, 420px);
  padding:16px 18px 24px; border-left:1px solid var(--rule); background:#F7F9FB;
  height:calc(100vh - var(--head, 49px)); overflow:auto; font-size:15px;
  line-height:1.5; }}
aside#info h3 {{ font-size:13px; text-transform:uppercase; letter-spacing:.06em;
  color:var(--muted); margin:0 0 10px; }}
dl {{ margin:0 0 14px; }} dt {{ font-size:13px; color:var(--muted); margin-top:10px; }}
dd {{ margin:3px 0 0; word-break:break-word; }}
.cname {{ font-size:19px; font-weight:700; line-height:1.3; }}
.cmeta {{ color:var(--muted); font-size:14px; margin:3px 0 12px; }}
/* Раскрывающийся раздел: строка-кнопка, содержимое — по щелчку */
.fold {{ margin:12px 0; border:1px solid #CBD5E1; border-radius:8px;
  background:#fff; }}
.fold > summary {{ list-style:none; cursor:pointer; display:flex;
  align-items:center; gap:7px; padding:10px 11px; font-weight:600;
  user-select:none; border-radius:8px; }}
.fold > summary::-webkit-details-marker {{ display:none; }}
.fold > summary:hover {{ background:#EEF3F6; }}
.fold[open] > summary {{ border-bottom:1px solid var(--rule);
  border-radius:8px 8px 0 0; }}
.ftoggle {{ margin-left:auto; color:#0B5D6B; font-size:14px; white-space:nowrap; }}
.fold:not([open]) .ftoggle::after {{ content:"Показать ▾"; }}
.fold[open] .ftoggle::after {{ content:"Скрыть ▴"; }}
.fbody {{ padding:4px 12px 10px; }}
.fbody > dl {{ margin:0; }}
.fbadge {{ padding:1px 9px; border-radius:10px; background:#E4EEF1;
  color:#0B5D6B; font-size:13px; font-weight:700; white-space:nowrap; }}
.fbadge.red {{ background:#FEE2E2; color:#B91C1C; }}
.fbadge.amber {{ background:#FEF3C7; color:#92400E; }}
.routes {{ padding-left:18px; margin:0; font-size:15px; }}
.routes li {{ padding:3px 0; }}

/* Узел — рамка с заголовком, как на эталоне */
.node {{ border:2px dashed #111827; border-radius:6px; padding:12px;
  margin-bottom:22px; }}
.node > h2 {{ margin:0 0 10px; font-size:17px; text-align:center; }}
.node .kind {{ font-size:12px; color:var(--muted); font-weight:400; }}
.node-body {{ display:flex; gap:26px; align-items:flex-start; }}
.side {{ width:230px; flex:none; display:flex; flex-direction:column; gap:20px; }}
.core {{ flex:1; border:1.5px solid #6B7280; border-radius:6px; padding:18px;
  background:var(--core); }}
.core > h3 {{ margin:0 0 10px; font-size:15px; text-align:center; }}

.row {{ display:flex; gap:26px; align-items:flex-start; flex-wrap:wrap; }}
.row > * {{ flex:1 1 0; min-width:150px; }}
.row.kernels {{ margin:26px 0; }}
/* Аппаратная подсистема ввода/вывода узкая, подсистема обмена — вдвое
   шире: на эталоне они делят строку примерно в таком отношении */
.row.top > .io {{ flex:1 1 0; }}
.row.top > .exchange {{ flex:2 1 0; }}
/* Уровни внутри подсистемы всегда стоят в ряд, а не переносятся */
.sys.exchange > .row, .sys.forming > .row {{ flex-wrap:nowrap; }}
.sys.exchange > .row > *, .sys.forming > .row > * {{ min-width:0; }}

section.sys {{ border:1.5px solid #6B7280; border-radius:5px; padding:14px;
  background:#fff; }}
section.sys > h4 {{ margin:0 0 8px; font-size:12.5px; text-align:center; }}
.sys.io {{ background:var(--io); }}
.sys.exchange {{ background:var(--exchange); }}
.sys.forming {{ background:var(--forming); }}
.sys.kernel {{ background:var(--kernel); }}
.sys.fstec {{ background:var(--fstec); }}

.level {{ border:1.2px solid #6B7280; border-radius:4px; padding:12px;
  background:#FCFCFD; }}
.level-title {{ font-weight:600; text-align:center; font-size:12px;
  margin-bottom:2px; }}
.level-sub {{ text-align:center; font-size:11px; color:var(--muted);
  margin-bottom:6px; }}
.sub {{ flex:1 1 0; min-width:150px; }}
.sub-title {{ font-weight:600; text-align:center; font-size:11.5px;
  margin-bottom:5px; }}

.cells {{ display:flex; flex-direction:column; gap:14px; }}
.cell {{ border:1.2px solid #6B7280; border-radius:3px; background:#fff;
  padding:6px 10px; font-size:13px; cursor:pointer; text-align:center; }}
.cell:hover {{ border-color:#0B5D6B; background:#F0F7F9; }}
.cell.sel {{ box-shadow:0 0 0 3px #0B5D6B; }}
.cell.vuln {{ border-color:#DC2626; }}
.cell.target {{ border-width:2px; }}
.cell i {{ color:var(--chi); font-style:italic; font-weight:600;
  margin-left:3px; }}
/* Маркер этапа ККА — цветной кружок α, как на эталоне */
.alpha {{ display:inline-block; min-width:22px; padding:1px 5px;
  margin-right:6px; border-radius:11px; color:#fff; font-size:11px;
  font-weight:700; text-align:center; }}
/* Класс слабости и уязвимость рядом с целью этапа — как на эталоне */
.alpha-detail {{ display:block; font-size:10.5px; text-decoration:none;
  font-weight:600; margin-top:2px; }}

/* Легенда этапов атаки в углу листа: на эталоне она вынесена слева
   от схемы и связывает цвет маркера с цепочкой CAPEC */
.legend-capec {{ border:1.5px solid #111827; border-radius:6px;
  background:#FFFDF7; padding:12px 16px; margin-bottom:22px;
  max-width:820px; }}
.legend-capec h4 {{ margin:0 0 8px; font-size:13px; }}
.legend-capec ol {{ list-style:none; padding:0; margin:0; }}
.legend-capec li {{ padding:4px 0; display:flex; align-items:baseline;
  gap:8px; flex-wrap:wrap; }}
.legend-capec .capec {{ font-weight:600; font-size:12.5px; }}
.legend-capec .what {{ color:var(--muted); font-size:12px; }}
.legend-capec .note {{ margin:8px 0 0; font-size:11.5px;
  color:var(--muted); }}
.dot {{ display:inline-block; width:9px; height:9px; border-radius:50%;
  margin-right:7px; vertical-align:middle; }}
.stages {{ list-style:none; padding:0; margin:0; font-size:15px; }}
.stages li {{ padding:9px 0; border-bottom:1px solid var(--rule); }}
.stages li:last-child {{ border-bottom:0; }}
.stages .sub {{ color:var(--muted); font-size:13.5px; margin-top:3px; }}
aside#info .alpha {{ font-size:12.5px; min-width:26px; }}
.routes b {{ font-weight:600; }}
/* Переход маршрута из узла в узел: на эталоне это длинная цветная линия */
#wires path.cross {{ stroke-width:3; stroke-dasharray:9 6; opacity:1; }}
body.hide-chi .cell i {{ display:none; }}
body.hide-chi .cell i.om {{ display:inline; }}
.alpha[hidden], .alpha-detail[hidden] {{ display:none; }}
.cell.omega {{ border-color:#B45309; border-width:2px; }}
.cell i.om {{ color:#B45309; }}
#entry {{ font:inherit; padding:4px 8px; max-width:440px;
  border:1px solid var(--rule); border-radius:6px; background:#fff; }}
#fw {{ margin:0 0 14px; padding:9px 12px; border-radius:8px;
  background:#FFFBEB; border:1px solid #FCD34D; }}
{fw_css}
#fw .fwbox {{ font-size:14.5px; }}
#fw .fwtitle {{ font-size:12px; }}
#fw .fwnode {{ font-size:13.5px; padding:2px 9px; }}
.fwnote {{ margin-top:3px; padding:5px 7px; border-radius:5px;
  background:#FFFBEB; border:1px solid #FCD34D; color:#7C2D12 !important; }}
ol.routes {{ list-style:none; padding:0; }}
.ritem {{ padding:0; }}
.rhead {{ cursor:pointer; padding:5px 7px; border-radius:6px; }}
.rclose {{ float:right; color:var(--muted); font-weight:400; margin-left:8px; }}
.rhead:hover .rclose {{ color:#B91C1C; }}
.rhead:hover {{ background:#EEF3F6; }}
.ritem.on > .rhead {{ background:#E4EEF1; font-weight:600; }}
.steps {{ list-style:none; margin:6px 0 8px 10px; padding:0 0 0 9px;
  border-left:2px solid #E2E7EC; }}
.step {{ display:flex; gap:9px; align-items:baseline; padding:3px 5px;
  cursor:pointer; font-size:14.5px; border-radius:5px; font-weight:400; }}
.step:hover {{ background:#EEF3F6; }}
.snode {{ font-size:13px; font-weight:700; color:#334155; padding:8px 5px 2px;
  text-transform:none; }}
.snode:first-child {{ padding-top:2px; }}
.step.off {{ color:var(--muted); cursor:default; }}
.stepno {{ flex:none; min-width:24px; height:24px; line-height:24px;
  border-radius:12px; color:#fff; font-size:12.5px; font-weight:700;
  text-align:center; }}
.hint {{ margin:4px 0 8px; font-size:13.5px; }}
dd.chips {{ display:flex; flex-wrap:wrap; gap:6px; margin-top:5px; }}
.rchip {{ padding:3px 12px; border-radius:13px; border:1.5px solid var(--rc);
  background:#fff; color:var(--rc); font-weight:700; font-size:14px; }}
.rchip.on {{ background:var(--rc); color:#fff; }}
/* Пояснение над карточкой: что сейчас нарисовано на схеме */
.explain {{ margin:0 0 12px; padding:10px 12px; border-radius:8px;
  background:#ECFDF5; border:1px solid #A7F3D0; color:#065F46;
  font-size:14.5px; line-height:1.5; }}
.explain.warn {{ background:#FFFBEB; border-color:#FCD34D; color:#7C2D12; }}
.nbo {{ color:#2563EB; }}
.nbi {{ color:#9333EA; }}
.nbb {{ color:#475569; }}
.nchip.both {{ border:1.5px solid #CBD5E1; color:#334155; }}
.nchip {{ padding:3px 11px; border-radius:13px; font-size:14px;
  background:#fff; cursor:pointer; }}
.nchip.out {{ border:1.5px solid #93C5FD; color:#1D4ED8; }}
.nchip.in {{ border:1.5px solid #D8B4FE; color:#7E22CE; }}
.nchip:hover {{ background:#F1F5F9; }}
.ritem.path {{ margin-bottom:12px; }}
.ritem.path > .rhead {{ cursor:default; }}
.legend-capec .what.na {{ color:#9A3412; }}
#routes-box h3 {{ margin-top:18px; }}
/* Легенда: образец пометки слева, объяснение простыми словами справа */
.legend {{ list-style:none; padding:0; margin:0; font-size:14.5px; line-height:1.45; }}
.legend li {{ display:flex; gap:12px; align-items:flex-start; padding:9px 0; }}
.legend li + li {{ border-top:1px solid var(--rule); }}
.sw {{ flex:none; width:68px; display:flex; justify-content:center; padding-top:3px; }}
.sw-line {{ display:block; overflow:visible; }}
.sw-box {{ position:relative; display:inline-block; width:46px; height:22px;
  border:1.2px solid #6B7280; border-radius:3px; background:#fff; margin-top:2px; }}
.sw-box.nb-out {{ outline:2px dashed #2563EB; outline-offset:1px; }}
.sw-box.nb-in {{ outline:2px dashed #9333EA; outline-offset:1px; }}
.sw-box.nb-both {{ outline:2px dashed #475569; outline-offset:1px; }}
.sw-box.sel {{ outline:2.5px solid #0B5D6B; outline-offset:1px; }}
.sw-box.vuln {{ border-color:#DC2626; }}
.sw-mark {{ position:absolute; right:-11px; top:-11px; width:18px; height:18px;
  border-radius:50%; border:2px solid #fff; color:#fff; font:700 12px/18px
  "Segoe UI",system-ui,sans-serif; font-style:normal; text-align:center; }}
.sw-mark.out {{ background:#2563EB; }}
.sw-mark.in {{ background:#9333EA; }}
.sw-mark.both {{ background:#475569; }}
.sw-chi {{ color:var(--chi); font-style:italic; font-weight:600; white-space:nowrap; }}
.sw-om {{ color:#B45309; font-style:italic; font-weight:600; }}
.nhint {{ font-size:13px; margin-top:6px; }}
.ritem.shown {{ margin-bottom:12px; }}
dl.near {{ margin:0 0 4px; }}
</style></head><body>
<header>
  <h1>{title}</h1><span class="stats">{stats}<span id="xstat"></span></span>
  {picker}
  <button id="chi">Скрыть маркеры χ</button>
  <button id="wires-toggle">Скрыть связи</button>
  <button id="clear-sel">Сбросить выделение</button>
  <span class="stats">щелчок по компоненту — путь угрозы до него, Esc — сброс</span>
</header>
<main>
  <div id="sheet"><svg id="wires"></svg><svg id="routes"></svg><div id="legend"></div>{nodes}</div>
  <aside id="info">
    <h3>Компонент</h3>
    <div id="card"><p class="stats">Щёлкните компонент схемы — на ней появится путь угрозы до него</p></div>
    <div id="fw" hidden></div>
    <div id="routes-box"></div>
  </aside>
</main>
<script>
const D = {data};
const LINKS = {links};
/* Наложения по точкам входа: маркеры χ (m), переходы между узлами (x),
   маршруты (r), этапы ККА (s), ячейка точки входа (w), экран (fw) */
const OV = {overlays};
{fw_js}
{script_body}
</script>
</body></html>
"""
