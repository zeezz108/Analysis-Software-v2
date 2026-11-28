"""
Экспорт маршрутов УБИ и вектора ККА в самостоятельную HTML-страницу.

Зачем
-----
То, что на плакате «Комплексные компьютерные атаки» выписано вручную:
четыре этапа ККА с маршрутами `ТрО №N.1 → … → ЦО №N`. Здесь это считается
волновым алгоритмом по графу компонентов всей сети.

Почему поле, а не список маршрутов
----------------------------------
Число маршрутов растёт экспоненциально: до одной цели в топологии из восьми
узлов ведёт 209 952 кратчайших маршрута. Список такой длины бесполезен и
неотрисовываем. Поле волны показывает все маршруты сразу в сжатом виде:
дорожка на каждый узел, по горизонтали — номер волнового фронта. Число
маршрутов считается сложением по полю, а конкретный маршрут разворачивается
по клику.

Что считает браузер, а что Python
---------------------------------
Волна, число маршрутов и вектор ККА пересчитываются на странице при каждой
смене точки входа ω — это чистая арифметика по списку смежности, её незачем
гонять через приложение.

Критичность V по методике ФСТЭК остаётся за Python: она требует поиска по
базам CVE и БДУ размером почти два гигабайта. Готовые оценки вкладываются
в страницу числами.

JavaScript повторяет models/kka.build_kka_vector шаг в шаг, включая плацдарм
после тупиковой цели и межсетевой экран: в страницу вкладываются узел-
источник каждой точки входа и непроходимые для него вершины
(models/topology_graph.firewall_blocked_map). Совпадение расчётов проверяет
tests/test_graph_view_browser.py.

Щелчок по этапу ККА показывает маршрут этапа — от его плацдарма, а не от
точки входа: поле волны перестраивается на волну этого этапа.
"""

from __future__ import annotations

import html
import json
from typing import Dict, Mapping, Sequence

from models.kka import (NOTE_NO_PATH, NOTE_NO_TARGETS, STAGE_PROFILES,
                        default_entry_point, entry_origins,
                        firewall_page_data)

__all__ = ["build_kka_html", "LEVEL_TITLES", "script_json",
           "FW_PANEL_CSS", "FW_PANEL_JS"]


# ===================================================================
# Блок «Межсетевой экран» — общий для страниц схем
# ===================================================================
# Раньше над схемой выводилось по строке на каждый закрытый узел: на схеме
# из трёх ЛВС это 25 одинаковых строк «Заблокировано межсетевым экраном
# узла … правилом …», и они занимали полэкрана. Теперь — одна строка-сводка
# и раскрывающийся список, где узлы собраны по правилам экрана.
#
# Вставляется в шаблоны через .format(), поэтому фигурные скобки здесь
# одинарные. Данные — подписи models.kka.firewall_label: {узел: причина}.

FW_PANEL_CSS = """
.fwbox { font-size:12.5px; color:#7C2D12; }
.fwbox summary { cursor:pointer; list-style:none; display:flex;
  align-items:center; gap:10px; flex-wrap:wrap; user-select:none; }
.fwbox summary::-webkit-details-marker { display:none; }
.fwtitle { font-weight:700; font-size:11px; letter-spacing:.03em;
  padding:2px 9px; border-radius:10px; background:#D97706; color:#fff;
  text-transform:uppercase; }
.fwtoggle { margin-left:auto; color:#B45309; font-weight:600; white-space:nowrap; }
.fwbox:not([open]) .fwtoggle::after { content:"Показать список ▾"; }
.fwbox[open] .fwtoggle::after { content:"Скрыть ▴"; }
.fwlist { max-height:38vh; overflow:auto; margin-top:6px; }
.fwgroup { padding:7px 0 6px; border-top:1px solid #FCD34D; }
.fwrule { font-weight:600; }
.fwcount { font-weight:400; color:#92400E; margin-left:4px; }
.fwnodes { display:flex; flex-wrap:wrap; gap:4px; margin-top:5px; }
.fwnode { padding:1px 8px; border-radius:10px; background:#fff;
  border:1px solid #FCD34D; color:#7C2D12; font-size:11.5px; }
"""

FW_PANEL_JS = """
/* ---------- межсетевой экран: сводка и список по правилам ---------- */
function fwEsc(t){ const d=document.createElement('div');
  d.textContent = (t===undefined || t===null) ? '' : String(t); return d.innerHTML; }
function fwPlural(n){ const t=n%100, d=n%10;
  const w=(t>=11&&t<=14)?'узлов':(d===1?'узел':((d>=2&&d<=4)?'узла':'узлов'));
  return n+' '+w; }
/* Узлы с одной причиной — одной группой, в порядке узлов на схеме */
function fwGroups(map, order){
  map = map || {};
  const ids = (order||[]).filter(n=>n in map);
  for(const n in map) if(ids.indexOf(n)<0) ids.push(n);
  const groups=[], at={};
  ids.forEach(n=>{ const l=map[n];
    if(!(l in at)){ at[l]=groups.length; groups.push({label:l, nodes:[]}); }
    groups[at[l]].nodes.push(n); });
  return groups;
}
/* Одна строка-сводка; список по правилам раскрывается по щелчку */
function fwPanel(map, order, names, source){
  const groups=fwGroups(map, order);
  if(!groups.length) return '';
  const total=groups.reduce((s,g)=>s+g.nodes.length, 0);
  const verb=(total%10===1 && total%100!==11) ? 'закрыт' : 'закрыто';
  const cap=t=>t ? t.charAt(0).toUpperCase()+t.slice(1) : t;
  return '<details class="fwbox"><summary><span class="fwtitle">Межсетевой экран</span>'+
    '<span>из «'+fwEsc(source)+'» межсетевым экраном '+verb+' <b>'+fwPlural(total)+'</b>'+
    (groups.length>1 ? ' · правил: '+groups.length : '')+'</span>'+
    '<span class="fwtoggle"></span></summary><div class="fwlist">'+
    groups.map(g=>'<div class="fwgroup"><div class="fwrule">'+fwEsc(cap(g.label))+
      '<span class="fwcount">— '+fwPlural(g.nodes.length)+'</span></div>'+
      '<div class="fwnodes">'+g.nodes.map(n=>'<span class="fwnode">'+
        fwEsc((names&&names[n])||n)+'</span>').join('')+'</div></div>').join('')+
    '</div></details>';
}
"""


# Подписи уровней по буквенным кодам. Аппаратный уровень встречается и
# с латинской «a», и с кириллической «а» — оба написания допустимы.
# Незнакомый код показывается как есть, страница от него не ломается.
LEVEL_TITLES = {
    "ω": "Точки входа", "f": "Физический", "z": "Канальный", "l": "Сетевой",
    "t": "Транспортный", "d": "Сеансовый", "r": "Представления",
    "q": "Прикладной", "i": "Драйверы", "w": "Разграничение доступа",
    "p": "Управление файлами", "v": "Управление процессами",
    "a": "Аппаратный", "а": "Аппаратный", "h": "Пользовательский",
}

# Цвета глубины волны: чем дальше фронт, тем «горячее»
DEPTH_COLORS = ["#0E7490", "#0891B2", "#0D9488", "#65A30D",
                "#CA8A04", "#EA580C", "#DC2626"]

# Цвета уровней критичности по таблице 2 Методики от 30.06.2025
CRIT_COLORS = {
    "Критический": "#DC2626",
    "Высокий": "#EA580C",
    "Средний": "#CA8A04",
    "Низкий": "#16A34A",
}


def _esc(text: object) -> str:
    return html.escape(str(text or ""), quote=True)


def _clean(name: str) -> str:
    """Убирает служебный CPE-суффикс из имени компонента."""
    return str(name or "").split("||", 1)[0].strip()


def script_json(data: object) -> str:
    """JSON для вставки внутрь <script>…</script>.

    json.dumps не экранирует «</»: имя узла или программы вида
    «Evil </script><script>…» закрыло бы блок скрипта раньше времени,
    страница сломалась бы, а вставленный код выполнился. «<\\/» внутри
    строки JavaScript означает тот же «</», а «<\\!--» — тот же «<!--»
    (иначе разбор скрипта уходит в особый режим и тоже ломается).
    """
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return (text.replace("</", "<\\/").replace("<!--", "<\\!--")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _entry_title(graph, vid: str, origin: str, names: Mapping[str, str]) -> str:
    """Подпись точки входа в списке: откуда через неё приходит атака."""
    vertex = graph.vertices[vid]
    title = f"{vertex.node_name} · {_clean(vertex.name)}"
    if origin and origin != vertex.node_id and origin in names:
        title += f" ← {names[origin]}"
    return title


def build_kka_html(graph, board,
                   assessments: Mapping[str, object],
                   cwe_map: Mapping[str, Sequence[int]],
                   title: str = "Маршруты УБИ") -> str:
    """Собирает страницу с полем волны, целями и вектором ККА.

    Args:
        graph: TopologyGraph — граф компонентов всей топологии
        board: схема сети (нужен порядок узлов и межсетевые экраны)
        assessments: оценки критичности по id вершины (FSTECAssessment)
        cwe_map: классы слабостей по id вершины — по ним подбираются
            цели этапов ККА
        title: заголовок страницы

    Returns:
        Готовый HTML одной строкой
    """
    order = [node.id for node in board.nodes if node.id in graph.by_node]
    for node_id in graph.by_node:
        if node_id not in order:
            order.append(node_id)

    node_names = {node.id: node.name for node in board.nodes}
    for node_id in order:
        ids = graph.by_node.get(node_id) or []
        node_names[node_id] = (graph.vertices[ids[0]].node_name
                               if ids else node_names.get(node_id, node_id))

    vertices: Dict[str, dict] = {}
    for vid, vertex in graph.vertices.items():
        level = "ω" if vertex.is_entry_point else str(vertex.level_code or "")
        item = {
            "n": _clean(vertex.name),
            "i": vertex.identifier,
            "nd": vertex.node_id,
            "nn": vertex.node_name,
            "lv": level,
            "lt": LEVEL_TITLES.get(level, level or "—"),
            "r": vertex.role,
            "t": vertex.component_type,
            "tg": bool(vertex.is_target),
        }
        assessment = assessments.get(vid)
        if assessment is not None:
            # Критичность без округления: по ней выбирается самый опасный
            # маршрут, и округление давало бы расхождение с расчётом в Python
            item["V"] = float(getattr(assessment, "V", 0.0) or 0.0)
            item["cl"] = getattr(assessment, "level", "")
            item["cve"] = getattr(assessment, "cve_id", "")
            item["bdu"] = getattr(assessment, "bdu_id", "")
            item["dl"] = getattr(assessment, "deadline", "")
        cwe = cwe_map.get(vid)
        if cwe:
            item["w"] = sorted(cwe)
        vertices[vid] = item

    origins = entry_origins(graph, board)
    firewall = firewall_page_data(graph, board)

    data = {
        "adj": {vid: [t for t in targets if t in graph.vertices]
                for vid, targets in graph.adjacency.items()},
        "v": vertices,
        "ent": [[vid, _entry_title(graph, vid, origins.get(vid, ""),
                                   node_names)]
                for vid in graph.entry_points],
        "def": default_entry_point(graph, board, origins),
        "org": origins,
        "blk": firewall["blk"],
        "fw": firewall["fw"],
        "nodes": [[nid, node_names[nid]] for nid in order],
        "names": node_names,
        "depth": DEPTH_COLORS,
        "crit": CRIT_COLORS,
        "notes": {"none": NOTE_NO_TARGETS, "path": NOTE_NO_PATH},
        "stages": [
            {"n": p.number, "name": p.name, "at": p.attack_type,
             "capec": p.capec_chain, "cwe": sorted(p.cwe_profile),
             "res": p.expected_result, "col": p.color}
            for p in STAGE_PROFILES
        ],
    }

    assessed = sum(1 for item in vertices.values() if "V" in item)
    stats = (f"узлов {len(order)} · вершин {len(graph.vertices)} · "
             f"рёбер {graph.edge_count} · с оценкой критичности {assessed}")

    return _PAGE.format(title=_esc(title), stats=_esc(stats),
                        data=script_json(data),
                        fw_css=FW_PANEL_CSS, fw_js=FW_PANEL_JS)


_PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
/* Схема всегда светлая: это технический чертёж, его печатают и вставляют
   в документ, а тёмная подложка делает цвета фронтов нечитаемыми. */
:root {{
  --paper:#FFFFFF; --surface:#FFFFFF; --ink:#111827; --muted:#4B5563;
  --rule:#D6DCE3; --faint:#EEF1F5; --accent:#0B5D6B; --panel:#F7F9FB;
  color-scheme:light;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--paper); color:var(--ink);
  font:14px/1.5 "Segoe UI",system-ui,sans-serif; overflow:hidden;
  height:100vh; display:flex; flex-direction:column; }}
header {{ display:flex; align-items:center; gap:16px; flex-wrap:wrap;
  padding:10px 18px; background:var(--panel);
  border-bottom:1px solid var(--rule); }}
h1 {{ font-size:16px; margin:0; font-weight:600; }}
.stats {{ color:var(--muted); font-size:13px; }}
#bar {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap;
  padding:8px 18px; background:var(--surface);
  border-bottom:1px solid var(--rule); }}
label {{ font-size:13px; color:var(--muted); }}
select {{ font:inherit; font-size:13px; padding:4px 8px; max-width:420px;
  border:1px solid var(--rule); border-radius:6px;
  background:var(--surface); color:var(--ink); }}
button {{ font:inherit; font-size:13px; padding:4px 12px; cursor:pointer;
  border:1px solid var(--rule); border-radius:6px;
  background:var(--surface); color:var(--ink); }}
button:hover, select:hover {{ border-color:var(--accent); }}
button.on {{ background:var(--accent); color:#fff; border-color:var(--accent); }}
main {{ display:flex; flex:1; min-height:0; }}
#fwbar {{ padding:7px 18px; background:#FFFBEB;
  border-bottom:1px solid #FCD34D; }}
{fw_css}
.stage.sel {{ box-shadow:0 0 0 2px var(--accent); }}
.stage {{ cursor:pointer; }}
.blocked {{ margin-top:12px; padding:7px 9px; border-radius:6px;
  background:#FFFBEB; border:1px solid #FCD34D; color:#7C2D12; font-size:12px; }}
.stage .fwnote {{ margin-top:4px; padding:5px 7px; border-radius:5px;
  background:#FFFBEB; border:1px solid #FCD34D; color:#7C2D12; font-size:11.5px; }}
#left {{ width:330px; border-right:1px solid var(--rule);
  background:var(--panel); overflow:auto; }}
#stage {{ flex:1; overflow:hidden; cursor:grab; background:var(--paper); }}
#stage.drag {{ cursor:grabbing; }}
#right {{ width:340px; border-left:1px solid var(--rule);
  background:var(--panel); padding:14px; overflow:auto; }}
h3 {{ font-size:12px; margin:0 0 9px; text-transform:uppercase;
  letter-spacing:.06em; color:var(--muted); }}
.tabs {{ display:flex; border-bottom:1px solid var(--rule); }}
.tabs button {{ flex:1; border:0; border-radius:0; padding:9px 4px;
  background:transparent; color:var(--muted); }}
.tabs button.on {{ background:var(--surface); color:var(--ink);
  font-weight:600; box-shadow:inset 0 -2px 0 var(--accent); }}
.pane {{ padding:12px; }}
.row {{ padding:7px 9px; border-radius:6px; cursor:pointer;
  border:1px solid transparent; }}
.row:hover {{ background:var(--faint); }}
.row.sel {{ background:#FFF; border-color:var(--accent); }}
.row b {{ font-weight:600; font-size:13px; }}
.row .sub {{ font-size:11.5px; color:var(--muted); }}
.chip {{ display:inline-block; padding:1px 7px; border-radius:9px;
  font-size:11px; color:#fff; font-weight:600; }}
dl {{ margin:0 0 16px; }}
dt {{ font-size:11px; color:var(--muted); margin-top:8px; }}
dd {{ margin:2px 0 0; font-size:13px; word-break:break-word; }}
ol.route {{ margin:0; padding-left:20px; font-size:12.5px; }}
ol.route li {{ padding:3px 0; }}
ol.route li.muted {{ list-style:none; margin-left:-20px; }}
ol.route li.cross {{ font-weight:600; }}
.muted {{ color:var(--muted); }}
.stage {{ border-left:4px solid var(--rule); padding:8px 10px;
  margin-bottom:10px; background:var(--surface); border-radius:0 6px 6px 0; }}
.stage h4 {{ margin:0 0 3px; font-size:13px; }}
.stage .sub {{ font-size:11.5px; color:var(--muted); }}
svg {{ display:block; }}
.lane {{ fill:#FBFCFD; stroke:#E2E7EC; stroke-width:1; }}
.lane-name {{ font-size:18px; font-weight:600; fill:var(--ink); }}
.axis {{ font-size:15px; fill:var(--muted); text-anchor:middle; }}
.dot {{ cursor:pointer; }}
.dot.sel circle {{ stroke:#111827; stroke-width:3.5; }}
.dot.on-route circle {{ stroke:#111827; stroke-width:2.5; }}
.dot text {{ font-size:11px; text-anchor:middle; fill:#fff;
  font-weight:600; pointer-events:none; }}
#link path {{ fill:none; stroke:#111827; stroke-width:2.5;
  stroke-linejoin:round; stroke-linecap:round; }}
</style></head><body>
<header>
  <h1>{title}</h1><span class="stats">{stats}</span>
  <span class="stats">колесо — масштаб, перетаскивание — панорама</span>
</header>
<div id="bar">
  <label for="entry">Точка входа ω:</label>
  <select id="entry"></select>
  <button id="fit">Вписать</button>
  <button id="clear">Сбросить маршрут</button>
  <span id="wavestat" class="stats"></span>
</div>
<div id="fwbar" hidden></div>
<main>
  <div id="left">
    <div class="tabs">
      <button id="tab-t" class="on">Целевые объекты</button>
      <button id="tab-s">Вектор ККА</button>
    </div>
    <div class="pane" id="pane-t"></div>
    <div class="pane" id="pane-s" hidden></div>
  </div>
  <div id="stage">
    <svg id="svg" width="100%" height="100%"><g id="world"></g></svg>
  </div>
  <div id="right">
    <h3>Компонент</h3>
    <dl id="info"><dd class="muted">Выберите цель или щёлкните вершину</dd></dl>
    <h3>Маршрут</h3>
    <ol class="route" id="route"><li class="muted">не выбран</li></ol>
  </div>
</main>
<script>
const D = {data};
const svg=document.getElementById('svg'), world=document.getElementById('world'),
      stage=document.getElementById('stage'), entrySel=document.getElementById('entry'),
      paneT=document.getElementById('pane-t'), paneS=document.getElementById('pane-s'),
      info=document.getElementById('info'), routeBox=document.getElementById('route'),
      waveStat=document.getElementById('wavestat'), fwBar=document.getElementById('fwbar');
const NS='http://www.w3.org/2000/svg';
let W=1200, H=800;

function esc(t){{ const d=document.createElement('div'); d.textContent=t;
  return d.innerHTML; }}
function el(tag, attrs, text){{ const n=document.createElementNS(NS, tag);
  for(const k in attrs) n.setAttribute(k, attrs[k]);
  if(text!==undefined) n.textContent=text;
  return n; }}
function fmtV(v){{ return (Math.round((v||0)*100)/100).toFixed(2); }}
/* Шаги — всегда число переходов (рёбер): маршрут из N вершин делает N−1 шаг.
   То же определение, что KKAStage.steps и steps_word в models/kka.py. */
function stepsWord(n){{ const t=n%100, d=n%10;
  const w=(t>=11&&t<=14)?'шагов':(d===1?'шаг':((d>=2&&d<=4)?'шага':'шагов'));
  return n+' '+w; }}

/* ---------- межсетевой экран ---------- */
/* Узел-источник трафика: для точки входа — откуда через неё приходит атака
   (WAN-порт — «Интернет»), для этапов ККА после первого — узел цели
   предыдущего этапа. Вершины узлов, трафик к которым из источника запрещён
   экраном, волна не проходит (models/topology_graph.impassable_vertices). */
const blockedCache={{}};
function blockedOf(origin){{
  if(!(origin in blockedCache)) blockedCache[origin]=new Set(D.blk[origin]||[]);
  return blockedCache[origin]; }}
function originOf(entry){{ return D.org[entry] || (D.v[entry] ? D.v[entry].nd : ''); }}
function blockedNodes(origin){{ return Object.keys(D.fw[origin]||{{}}); }}
{fw_js}
/* Пояснение к этапу, цели которого закрыты экраном. Дословно как
   models.kka.firewall_note: узлы с одной причиной — вместе, длинный
   список — «и ещё N узлов» */
function namesText(names){{
  const q=names.map(n=>'«'+n+'»');
  if(q.length<=4) return q.join(', ');
  return q.slice(0,3).join(', ')+' и ещё '+fwPlural(q.length-3);
}}
function stageFwNote(origin, nodes){{
  const m=D.fw[origin]||{{}}, groups=[], at={{}};
  nodes.forEach(n=>{{ const l=m[n]||'межсетевой экран';
    if(!(l in at)){{ at[l]=groups.length; groups.push([l, []]); }}
    groups[at[l]][1].push(D.names[n]||n); }});
  return 'Этап не реализуется: цели закрыты межсетевым экраном — '+
    groups.map(g=>namesText(g[1])+' ('+g[0]+')').join('; ');
}}

/* ---------- волновой алгоритм (алгоритм Ли) ---------- */
/* Тот же обход, что в models/wave.py: фронт волны шаг за шагом,
   у каждой вершины запоминаются все предшественники кратчайшего пути. */
function propagate(entry, blocked){{
  const dist={{}}, preds={{}}, order=[];
  let maxDepth=0;
  if(blocked && blocked.has(entry))
    return {{dist:dist, preds:preds, order:order, maxDepth:0, entry:entry}};
  dist[entry]=0; preds[entry]=[]; order.push(entry);
  let frontier=[entry];
  while(frontier.length){{
    const next=[];
    for(const v of frontier){{
      const d=dist[v]+1;
      for(const t of (D.adj[v]||[])){{
        if(blocked && blocked.has(t)) continue;
        if(!(t in dist)){{ dist[t]=d; preds[t]=[v]; next.push(t); order.push(t);
          if(d>maxDepth) maxDepth=d; }}
        else if(dist[t]===d && preds[t].indexOf(v)<0){{ preds[t].push(v); }}
      }}
    }}
    frontier=next;
  }}
  return {{dist:dist, preds:preds, order:order, maxDepth:maxDepth, entry:entry}};
}}

/* Число кратчайших маршрутов — сложением по полю, а не перебором:
   у вершины их столько, сколько суммарно у её предшественников. */
function countRoutes(field){{
  const counts={{}};
  for(const vid of field.order){{
    const preds=field.preds[vid];
    if(!preds.length){{ counts[vid]=1; continue; }}
    let total=0;
    for(const p of preds) total+=(counts[p]||0);
    counts[vid]=total;
  }}
  return counts;
}}

/* Из множества кратчайших маршрутов показываем самый опасный: тот,
   у которого больше суммарная критичность вершин. Считается тем же
   одним проходом по полю, что и число маршрутов, только вместо суммы
   берётся максимум — как rank_routes в models/wave.py.

   Сравнивать нужно именно накопленный вес маршрута, а не критичность
   соседней вершины: локально самый тяжёлый сосед может вести по цепочке
   безобидных компонентов. */
function rankRoutes(field){{
  const best={{}}, chosen={{}};
  for(const vid of field.order){{
    const preds=field.preds[vid]||[], own=vOf(vid);
    if(!preds.length){{ best[vid]=own; continue; }}
    let top=preds[0];
    for(const p of preds) if((best[p]||0) > (best[top]||0)) top=p;
    best[vid]=(best[top]||0)+own;
    chosen[vid]=top;
  }}
  return chosen;
}}

function restoreRoute(field, target){{
  if(!(target in field.dist)) return [];
  const chosen=field.chosen || (field.chosen=rankRoutes(field));
  const path=[target]; let cur=target;
  while(chosen[cur]!==undefined){{ cur=chosen[cur]; path.push(cur); }}
  return path.reverse();
}}
function vOf(vid){{ const it=D.v[vid]; return (it && it.V) || 0; }}

/* ---------- вектор ККА ---------- */
/* Повторяет models/kka.build_kka_vector: цель этапа — вершина с уязвимостью
   нужного класса CWE на новом узле, по возможности глубже предыдущей.
   Следующий этап стартует с плацдарма в захваченном узле: с самой цели,
   если из неё есть выход, иначе с несущей вершины того же узла — иначе
   тупиковая цель (ARP, IP-адрес, файловая система) обрывала бы вектор. */
function footholdOf(route, target){{
  if((D.adj[target]||[]).length) return target;
  const nd=D.v[target].nd;
  for(let i=route.length-2; i>=0; i--){{
    const v=route[i];
    if(D.v[v].nd===nd && (D.adj[v]||[]).length) return v;
  }}
  return route.length>=2 ? route[route.length-2] : target;
}}

function explainMissing(profile, position, origin, blocked, matches){{
  const stage={{profile:profile, reachable:false, source:position,
    origin:origin, blockedNodes:[]}};
  const anywhere=Object.keys(D.v).filter(matches);
  if(!anywhere.length){{ stage.note=D.notes.none; return stage; }}
  if(blocked.size){{
    const free=propagate(position, null);
    const nodes=[...new Set(anywhere.filter(v=>v in free.dist)
                                     .map(v=>D.v[v].nd))].sort();
    if(nodes.length){{
      stage.blockedNodes=nodes;
      stage.note=stageFwNote(origin, nodes);
      return stage;
    }}
  }}
  stage.note=D.notes.path;
  return stage;
}}

function buildKKA(entry){{
  const base=propagate(entry, null), nodeDepth={{}};
  for(const vid in base.dist){{
    const nd=D.v[vid].nd;
    if(!(nd in nodeDepth) || base.dist[vid]<nodeDepth[nd]) nodeDepth[nd]=base.dist[vid];
  }}
  let position=entry, origin=originOf(entry), reached=-1;
  const used=new Set(), result=[];
  D.stages.forEach((profile, index)=>{{
    const blocked=blockedOf(origin);
    const wave=propagate(position, blocked), counts=countRoutes(wave);
    const profileCwe=new Set(profile.cwe);
    const matches=(vid)=>{{
      const item=D.v[vid];
      return vid!==position && ('V' in item) && !!item.w &&
        item.w.some(x=>profileCwe.has(x)) && !used.has(item.nd);
    }};
    const suitable=(minDepth)=>{{
      const out=[];
      for(const vid in wave.dist){{
        if(!matches(vid)) continue;
        if((nodeDepth[D.v[vid].nd]||0) < minDepth) continue;
        out.push(vid);
      }}
      return out;
    }};
    let candidates=suitable(reached+1);
    if(!candidates.length) candidates=suitable(0);
    if(!candidates.length){{
      result.push(explainMissing(profile, position, origin, blocked, matches));
      return;
    }}
    const last = index === D.stages.length-1;
    /* Завершающий этап — НСД к защищаемой информации: цель лежит глубже
       всего. Одной критичностью тут руководствоваться нельзя — по таблице 1
       Методики сетевые устройства весят 0,9, а серверы 0,7, поэтому
       уязвимость коммутатора обгоняет уязвимость сервера БД. */
    let target=candidates[0];
    for(const vid of candidates){{
      const a=[nodeDepth[D.v[vid].nd]||0, vOf(vid)];
      const b=[nodeDepth[D.v[target].nd]||0, vOf(target)];
      const better = last
        ? (a[0]>b[0] || (a[0]===b[0] && a[1]>b[1]))
        : (a[0]<b[0] || (a[0]===b[0] && a[1]>b[1]));
      if(better) target=vid;
    }}
    const path=restoreRoute(wave, target);
    const foothold=footholdOf(path, target);
    result.push({{profile:profile, reachable:true, target:target, route:path,
      count:counts[target]||0, V:vOf(target), source:position,
      origin:origin, foothold:foothold}});
    used.add(D.v[target].nd);
    reached=Math.max(reached, nodeDepth[D.v[target].nd]||0);
    position=foothold;
    origin=D.v[target].nd;
  }});
  return result;
}}

/* ---------- поле волны ---------- */
/* Геометрия поля. Ширина ячейки подобрана под CELL_COLS кружков в ряд:
   на одном фронте внутри узла их бывает за десяток, и в один ряд они
   не помещаются. Высота дорожки не фиксирована — она считается по самой
   плотной ячейке узла, иначе кружки вылезают на соседнюю дорожку. */
const R=13, GAP=5, CELL_COLS=3;
const CELL_W=R*2+GAP, ROW_H=R*2+GAP;
const STEP_X=CELL_COLS*CELL_W+16, LEFT=200, TOP=58, PAD=26, LANE_PAD=15;
/* entryField — волна от точки входа; field — то, что нарисовано сейчас:
   волна от точки входа или, после щелчка по этапу ККА, волна этапа
   от его плацдарма. */
let entryField=null, field=null, counts={{}}, entryId='', selected='',
    route=[], posOf={{}}, vector=[], stageView=null;

function depthColour(depth){{
  if(!field || !field.maxDepth) return D.depth[0];
  const i=Math.round(depth/field.maxDepth*(D.depth.length-1));
  return D.depth[Math.max(0, Math.min(D.depth.length-1, i))];
}}

function drawField(){{
  world.replaceChildren(); posOf={{}};
  if(!field){{ W=1200; H=800; applyView(); return; }}

  /* Дорожка на узел, по горизонтали — номер волнового фронта.
     Узлы идут в порядке, в котором до них дошла волна. */
  const firstSeen={{}};
  for(const vid of field.order){{
    const nd=D.v[vid].nd;
    if(!(nd in firstSeen)) firstSeen[nd]=field.dist[vid];
  }}
  const lanes=D.nodes.filter(n=>n[0] in firstSeen)
                     .sort((a,b)=>firstSeen[a[0]]-firstSeen[b[0]]);

  /* Сначала раскладываем вершины по ячейкам и считаем, сколько рядов
     нужно каждой дорожке. Только после этого известна её высота. */
  const cells={{}}, laneRows={{}};
  lanes.forEach(lane=>{{
    const byDepth={{}};
    let rows=1;
    for(const vid of (grouped[lane[0]]||[])){{
      if(!(vid in field.dist)) continue;
      const d=field.dist[vid];
      (byDepth[d]=byDepth[d]||[]).push(vid);
    }}
    for(const d in byDepth){{
      byDepth[d].sort((a,b)=>D.v[a].i.localeCompare(D.v[b].i));
      rows=Math.max(rows, Math.ceil(byDepth[d].length/CELL_COLS));
    }}
    cells[lane[0]]=byDepth;
    laneRows[lane[0]]=rows;
  }});

  W=LEFT+(field.maxDepth+1)*STEP_X+PAD;

  for(let d=0; d<=field.maxDepth; d++)
    world.appendChild(el('text', {{class:'axis', x:LEFT+d*STEP_X, y:36}},
      'фронт '+d));

  let y=TOP;
  lanes.forEach(lane=>{{
    const rows=laneRows[lane[0]];
    const laneH=LANE_PAD*2+rows*ROW_H;

    world.appendChild(el('rect', {{class:'lane', x:PAD, y:y,
      width:W-PAD*2, height:laneH, rx:10}}));
    /* Имя узла — слева, вне поля кружков и по центру дорожки:
       так оно не отнимает высоту и не наезжает на вершины. */
    world.appendChild(el('text', {{class:'lane-name', x:PAD+16,
      y:y+laneH/2+5}}, lane[1]));

    const byDepth=cells[lane[0]];
    for(const d in byDepth){{
      const ids=byDepth[d];
      ids.forEach((vid, k)=>{{
        const inRow=Math.min(ids.length-Math.floor(k/CELL_COLS)*CELL_COLS,
                             CELL_COLS);
        const cx=LEFT+d*STEP_X+((k%CELL_COLS)-(inRow-1)/2)*CELL_W;
        const cy=y+LANE_PAD+R+Math.floor(k/CELL_COLS)*ROW_H;
        posOf[vid]=[cx, cy];
        const item=D.v[vid];
        const colour=('cl' in item && D.crit[item.cl]) ? D.crit[item.cl]
                                                       : depthColour(field.dist[vid]);
        const g=el('g', {{class:'dot', 'data-id':vid}});
        g.appendChild(el('circle', {{r:R, cx:cx, cy:cy, fill:colour,
          stroke:'#FFFFFF', 'stroke-width':1.5}}));
        g.appendChild(el('text', {{x:cx, y:cy+3.5}}, item.i.slice(0,4)));
        g.appendChild(el('title', {{}},
          item.nn + ' · ' + item.n + '\\n' + item.i + ' · ' + item.lt +
          ('V' in item ? '\\nV ' + fmtV(item.V) + ' · ' + item.cl : '')));
        g.addEventListener('click', ev=>{{ ev.stopPropagation();
          pickTarget(vid); }});
        world.appendChild(g);
      }});
    }}
    y += laneH + 14;
  }});

  H=y+PAD;

  world.appendChild(el('g', {{id:'link'}}));
  drawRoute();
  applyView();
}}

function drawRoute(){{
  const layer=document.getElementById('link');
  if(!layer) return;
  layer.replaceChildren();
  [...world.querySelectorAll('.dot')].forEach(d=>
    d.classList.remove('on-route','sel'));
  if(!route.length) return;
  let d='';
  route.forEach((vid, i)=>{{
    const p=posOf[vid];
    if(!p) return;
    const g=world.querySelector('.dot[data-id="'+CSS.escape(vid)+'"]');
    if(g) g.classList.add(i===route.length-1?'sel':'on-route');
    d += (d?' L':'M')+p[0]+','+p[1];
  }});
  if(d) layer.appendChild(el('path', {{d:d}}));
}}

/* ---------- панорама и масштаб ---------- */
let s=1, tx=0, ty=0;
function apply(){{ world.setAttribute('transform',
  'translate('+tx+','+ty+') scale('+s+')'); }}
function fitScale(){{ const r=stage.getBoundingClientRect();
  return Math.min(r.width/W, r.height/H)*0.97; }}
/* При открытии показываем поле целиком, но в двух пределах: не крупнее
   1:1, иначе на маленькой схеме кружки растягиваются во весь экран, и не
   мельче 0,55 — за этим порогом подписи в кружках не прочитать, лучше
   осмотреть панорамой. Что помещается, центрируем по обеим осям, иначе
   схема прижимается к углу и половина экрана пустует. */
function applyView(){{ const r=stage.getBoundingClientRect();
  svg.setAttribute('viewBox','0 0 '+r.width+' '+r.height);
  s=Math.min(1, Math.max(fitScale(), 0.5));
  tx = W*s < r.width ? (r.width-W*s)/2 : PAD;
  ty = H*s < r.height ? (r.height-H*s)/2 : PAD;
  apply(); }}
function fit(){{ const r=stage.getBoundingClientRect();
  s=fitScale(); tx=(r.width-W*s)/2; ty=(r.height-H*s)/2; apply(); }}
document.getElementById('fit').onclick=fit;
window.addEventListener('resize', ()=>{{ const r=stage.getBoundingClientRect();
  svg.setAttribute('viewBox','0 0 '+r.width+' '+r.height); apply(); }});
stage.addEventListener('wheel', e=>{{ e.preventDefault();
  const r=stage.getBoundingClientRect(), mx=e.clientX-r.left, my=e.clientY-r.top;
  const k=e.deltaY<0?1.12:1/1.12, ns=Math.max(0.05,Math.min(8,s*k));
  tx=mx-(mx-tx)*(ns/s); ty=my-(my-ty)*(ns/s); s=ns; apply(); }}, {{passive:false}});
let drag=null;
stage.addEventListener('mousedown', e=>{{ drag={{x:e.clientX-tx,y:e.clientY-ty}};
  stage.classList.add('drag'); }});
window.addEventListener('mousemove', e=>{{ if(!drag) return;
  tx=e.clientX-drag.x; ty=e.clientY-drag.y; apply(); }});
window.addEventListener('mouseup', ()=>{{ drag=null; stage.classList.remove('drag'); }});

/* ---------- панели ---------- */
const grouped={{}};
for(const vid in D.v) (grouped[D.v[vid].nd]=grouped[D.v[vid].nd]||[]).push(vid);


function fillTargets(){{
  if(!entryField){{ paneT.innerHTML='<div class="muted">Выберите точку входа ω</div>';
    return; }}
  const entryCounts=countRoutes(entryField);
  const rows=[];
  for(const vid in entryField.dist){{
    const item=D.v[vid];
    if(!item.tg) continue;
    rows.push(vid);
  }}
  /* Сортировка по критичности: без оценки — по глубине, как в поле волны */
  rows.sort((a,b)=>(vOf(b)-vOf(a)) || (entryField.dist[a]-entryField.dist[b]));
  const closed=blockedNodes(originOf(entryId)).length;
  paneT.innerHTML = (rows.length ? rows.map(vid=>{{
    const item=D.v[vid], n=entryCounts[vid]||0;
    const chip = ('cl' in item)
      ? '<span class="chip" style="background:'+(D.crit[item.cl]||'#64748B')+
        '">'+esc(item.cl)+' '+fmtV(item.V)+'</span> ' : '';
    return '<div class="row" data-id="'+esc(vid)+'">'+chip+
      '<b>'+esc(item.n)+'</b><div class="sub">'+esc(item.nn)+' · '+
      esc(item.i)+' · '+esc(item.lt)+'</div>'+
      '<div class="sub">'+stepsWord(entryField.dist[vid])+' · маршрутов '+
      n.toLocaleString('ru-RU')+'</div></div>';
  }}).join('') : '<div class="muted">Целевых объектов не достигнуто</div>')
  + (closed ? '<div class="blocked">Межсетевой экран закрывает ещё '+
      fwPlural(closed)+' — их список в строке над схемой</div>' : '');
  paneT.querySelectorAll('.row').forEach(r=>
    r.onclick=()=>{{ showEntryField(); pickTarget(r.dataset.id); }});
}}

function fillStages(){{
  if(!entryField){{ paneS.innerHTML='<div class="muted">Выберите точку входа ω</div>';
    return; }}
  paneS.innerHTML=vector.map((stage, k)=>{{
    const p=stage.profile;
    let body;
    if(stage.reachable){{
      const item=D.v[stage.target];
      body='<div class="sub">ЦО: <b>'+esc(item.n)+'</b> · '+esc(item.nn)+'</div>'+
        '<div class="sub">'+stepsWord(stage.route.length-1)+' · маршрутов '+
        stage.count.toLocaleString('ru-RU')+
        (stage.V?' · V '+fmtV(stage.V):'')+'</div>';
      if(stage.foothold && stage.foothold!==stage.target){{
        const f=D.v[stage.foothold];
        body+='<div class="sub">цель — тупик, следующий этап начинается с «'+
          esc(f.n)+'» ('+esc(f.i)+') того же узла</div>';
      }}
    }} else {{
      const fw=stage.blockedNodes && stage.blockedNodes.length;
      body='<div class="'+(fw?'fwnote':'sub')+'">'+esc(stage.note)+'</div>';
    }}
    const sel = (stageView===stage) ? ' sel' : '';
    return '<div class="stage'+sel+'" style="border-left-color:'+p.col+'" '+
      'data-k="'+k+'">'+
      '<h4 style="color:'+p.col+'">α'+p.n+' · '+esc(p.name)+'</h4>'+
      '<div class="sub">'+esc(p.at)+' · '+esc(p.capec)+'</div>'+
      body+'<div class="sub">'+esc(p.res)+'</div></div>';
  }}).join('');
  paneS.querySelectorAll('.stage').forEach(card=>
    card.onclick=()=>pickStage(vector[Number(card.dataset.k)]));
}}

function showInfo(vid){{
  const item=D.v[vid];
  const rows=[['Узел', item.nn], ['Идентификатор', item.i],
    ['Наименование', item.n], ['Уровень', item.lt],
    ['Роль', item.r||'—'], ['Тип', item.t]];
  if(field && vid in field.dist){{
    rows.push([stageView ? 'Шагов от начала этапа' : 'Шагов от ω',
               field.dist[vid]]);
    rows.push(['Кратчайших маршрутов', (counts[vid]||0).toLocaleString('ru-RU')]);
  }}
  if('V' in item){{
    rows.push(['Критичность V', fmtV(item.V)+' — '+item.cl]);
    if(item.cve) rows.push(['CVE', item.cve]);
    if(item.bdu) rows.push(['БДУ ФСТЭК', item.bdu]);
    if(item.dl) rows.push(['Срок устранения', item.dl]);
  }}
  info.innerHTML=rows.map(r=>'<dt>'+esc(r[0])+'</dt><dd>'+esc(String(r[1]))+'</dd>').join('');
}}

function showRoute(){{
  if(!route.length){{ routeBox.innerHTML='<li class="muted">не выбран</li>';
    return; }}
  let prev=null;
  routeBox.innerHTML=route.map(vid=>{{
    const item=D.v[vid];
    const cross = prev!==null && item.nd!==prev;
    prev=item.nd;
    return '<li'+(cross?' class="cross"':'')+'>'+esc(item.nn)+' · '+
      esc(item.n)+' <span class="muted">('+esc(item.i)+')</span></li>';
  }}).join('') + '<li class="muted">'+stepsWord(route.length-1)+'</li>';
}}

function markStages(){{
  paneS.querySelectorAll('.stage').forEach(card=>
    card.classList.toggle('sel', vector[Number(card.dataset.k)]===stageView));
}}

function setWaveStat(){{
  if(!field){{ waveStat.textContent=''; return; }}
  const base='достигнуто '+Object.keys(field.dist).length+' вершин · глубина '+
    field.maxDepth;
  if(stageView){{
    const src=D.v[stageView.source];
    waveStat.textContent='поле волны этапа α'+stageView.profile.n+
      ' от «'+src.nn+' · '+src.n+'» · '+base;
  }} else waveStat.textContent=base;
}}

/* Межсетевой экран: строка под панелью инструментов — сколько узлов
   волна из текущего источника не проходит; список по правилам — по щелчку */
function setFwBar(origin){{
  const page=origin ? fwPanel(D.fw[origin], D.nodes.map(n=>n[0]), D.names,
                              D.names[origin]||origin) : '';
  fwBar.hidden=!page;
  fwBar.innerHTML=page;
}}

/* Поле от точки входа — после просмотра этапа возвращаемся к нему */
function showEntryField(){{
  if(!stageView) return;
  stageView=null; field=entryField; counts=countRoutes(field);
  route=[]; selected='';
  drawField(); setWaveStat(); setFwBar(originOf(entryId)); markStages();
}}

function pickTarget(vid){{
  selected=vid;
  route = field ? restoreRoute(field, vid) : [];
  paneT.querySelectorAll('.row').forEach(r=>
    r.classList.toggle('sel', r.dataset.id===vid));
  showInfo(vid); showRoute(); drawRoute();
}}

/* Щелчок по этапу ККА: рисуется посчитанный маршрут этапа — от его
   плацдарма, а не от точки входа. Для этого поле перестраивается: это
   волна этапа с учётом межсетевого экрана его узла-источника. */
function pickStage(st){{
  if(!st) return;
  if(!st.reachable){{
    showEntryField();
    route=[]; selected=''; drawRoute(); showRoute();
    info.innerHTML='<dt>Этап α'+st.profile.n+'</dt><dd>'+esc(st.note)+'</dd>';
    return;
  }}
  stageView=st;
  field=propagate(st.source, blockedOf(st.origin));
  counts=countRoutes(field);
  route=st.route.slice();
  selected=st.target;
  drawField(); setWaveStat(); setFwBar(st.origin); markStages();
  showInfo(st.target); showRoute();
}}

/* ---------- вкладки ---------- */
const tabT=document.getElementById('tab-t'), tabS=document.getElementById('tab-s');
tabT.onclick=()=>{{ tabT.classList.add('on'); tabS.classList.remove('on');
  paneT.hidden=false; paneS.hidden=true; }};
tabS.onclick=()=>{{ tabS.classList.add('on'); tabT.classList.remove('on');
  paneS.hidden=false; paneT.hidden=true; fillStages(); }};

/* ---------- точка входа ---------- */
D.ent.forEach(e=>{{ const o=document.createElement('option');
  o.value=e[0]; o.textContent=e[1]; entrySel.appendChild(o); }});
entrySel.onchange=()=>{{
  entryId=entrySel.value;
  entryField=entryId?propagate(entryId, blockedOf(originOf(entryId))):null;
  field=entryField; stageView=null;
  counts=field?countRoutes(field):{{}};
  vector=entryId?buildKKA(entryId):[];
  selected=''; route=[];
  setWaveStat(); setFwBar(entryId?originOf(entryId):'');
  drawField(); fillTargets(); fillStages();
  routeBox.innerHTML='<li class="muted">не выбран</li>';
  info.innerHTML='<dd class="muted">Выберите цель или щёлкните вершину</dd>';
}};
document.getElementById('clear').onclick=()=>{{
  showEntryField(); selected=''; route=[];
  paneT.querySelectorAll('.row').forEach(r=>r.classList.remove('sel'));
  drawRoute(); showRoute();
  info.innerHTML='<dd class="muted">Выберите цель или щёлкните вершину</dd>'; }};

/* По умолчанию — точка входа, обращённая к Интернету */
if(D.ent.length){{ entrySel.value=D.def || D.ent[0][0]; }}
entrySel.onchange();
</script>
</body></html>
"""
