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
"""

from __future__ import annotations

import html
import json
from typing import Dict, List, Mapping, Sequence

from models.kka import STAGE_PROFILES

__all__ = ["build_kka_html"]


LEVEL_TITLES = {
    "ω": "Точки входа", "f": "Физический", "z": "Канальный", "l": "Сетевой",
    "t": "Транспортный", "d": "Сеансовый", "r": "Представления",
    "q": "Прикладной", "i": "Драйверы", "w": "Разграничение доступа",
    "p": "Управление файлами", "v": "Управление процессами",
    "a": "Аппаратный", "h": "Пользовательский",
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


def build_kka_html(graph, board,
                   assessments: Mapping[str, object],
                   cwe_map: Mapping[str, Sequence[int]],
                   title: str = "Маршруты УБИ") -> str:
    """Собирает страницу с полем волны, целями и вектором ККА.

    Args:
        graph: TopologyGraph — граф компонентов всей топологии
        board: схема сети (нужен порядок узлов)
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

    node_names = {}
    for node_id in order:
        ids = graph.by_node.get(node_id) or []
        node_names[node_id] = (graph.vertices[ids[0]].node_name
                               if ids else node_id)

    vertices: Dict[str, dict] = {}
    for vid, vertex in graph.vertices.items():
        level = "ω" if vertex.is_entry_point else vertex.level_code
        item = {
            "n": _clean(vertex.name),
            "i": vertex.identifier,
            "nd": vertex.node_id,
            "nn": vertex.node_name,
            "lv": level,
            "lt": LEVEL_TITLES.get(level, level),
            "r": vertex.role,
            "t": vertex.component_type,
            "tg": bool(vertex.is_target),
        }
        assessment = assessments.get(vid)
        if assessment is not None:
            item["V"] = round(float(getattr(assessment, "V", 0.0) or 0.0), 2)
            item["cl"] = getattr(assessment, "level", "")
            item["cve"] = getattr(assessment, "cve_id", "")
            item["bdu"] = getattr(assessment, "bdu_id", "")
            item["dl"] = getattr(assessment, "deadline", "")
        cwe = cwe_map.get(vid)
        if cwe:
            item["w"] = sorted(cwe)
        vertices[vid] = item

    data = {
        "adj": {vid: [t for t in targets if t in graph.vertices]
                for vid, targets in graph.adjacency.items()},
        "v": vertices,
        "ent": [[vid, f"{graph.vertices[vid].node_name} · "
                      f"{_clean(graph.vertices[vid].name)}"]
                for vid in graph.entry_points],
        "nodes": [[nid, node_names[nid]] for nid in order],
        "depth": DEPTH_COLORS,
        "crit": CRIT_COLORS,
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
                        data=json.dumps(data, ensure_ascii=False,
                                        separators=(",", ":")))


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
  font:14px/1.5 "Segoe UI",system-ui,sans-serif; overflow:hidden; }}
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
main {{ display:flex; height:calc(100vh - 92px); }}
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
      waveStat=document.getElementById('wavestat');
const NS='http://www.w3.org/2000/svg';
let W=1200, H=800;

function esc(t){{ const d=document.createElement('div'); d.textContent=t;
  return d.innerHTML; }}
function el(tag, attrs, text){{ const n=document.createElementNS(NS, tag);
  for(const k in attrs) n.setAttribute(k, attrs[k]);
  if(text!==undefined) n.textContent=text;
  return n; }}

/* ---------- волновой алгоритм (алгоритм Ли) ---------- */
/* Тот же обход, что в models/wave.py: фронт волны шаг за шагом,
   у каждой вершины запоминаются все предшественники кратчайшего пути. */
function propagate(entry){{
  const dist={{}}, preds={{}}, order=[];
  dist[entry]=0; preds[entry]=[]; order.push(entry);
  let frontier=[entry], maxDepth=0;
  while(frontier.length){{
    const next=[];
    for(const v of frontier){{
      const d=dist[v]+1;
      for(const t of (D.adj[v]||[])){{
        if(!(t in dist)){{ dist[t]=d; preds[t]=[v]; next.push(t); order.push(t);
          if(d>maxDepth) maxDepth=d; }}
        else if(dist[t]===d){{ preds[t].push(v); }}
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
  counts[field.entry]=1;
  for(const vid of field.order){{
    if(vid===field.entry) continue;
    let total=0;
    for(const p of field.preds[vid]) total+=(counts[p]||0);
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
   нужного класса CWE на новом узле, по возможности глубже предыдущей. */
function buildKKA(entry){{
  const base=propagate(entry), nodeDepth={{}};
  for(const vid in base.dist){{
    const nd=D.v[vid].nd;
    if(!(nd in nodeDepth) || base.dist[vid]<nodeDepth[nd]) nodeDepth[nd]=base.dist[vid];
  }}
  let position=entry, reached=-1;
  const used=new Set(), result=[];
  D.stages.forEach((profile, index)=>{{
    const wave=propagate(position), counts=countRoutes(wave);
    const profileCwe=new Set(profile.cwe);
    const suitable=(minDepth)=>{{
      const out=[];
      for(const vid in wave.dist){{
        const item=D.v[vid];
        if(vid===position || !('V' in item) || !item.w) continue;
        if(used.has(item.nd)) continue;
        if((nodeDepth[item.nd]||0) < minDepth) continue;
        if(!item.w.some(x=>profileCwe.has(x))) continue;
        out.push(vid);
      }}
      return out;
    }};
    let candidates=suitable(reached+1);
    if(!candidates.length) candidates=suitable(0);
    if(!candidates.length){{
      result.push({{profile:profile, reachable:false,
        note:'Нет достижимых компонентов с уязвимостями этого класса '+
             'на новых узлах — этап не реализуется'}});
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
    result.push({{profile:profile, reachable:true, target:target, route:path,
      count:counts[target]||0, V:vOf(target), source:position}});
    used.add(D.v[target].nd);
    reached=Math.max(reached, nodeDepth[D.v[target].nd]||0);
    position=target;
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
let field=null, counts={{}}, entryId='', selected='', route=[], posOf={{}};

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
          ('V' in item ? '\\nV ' + item.V + ' · ' + item.cl : '')));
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
  if(!field){{ paneT.innerHTML='<div class="muted">Выберите точку входа ω</div>';
    return; }}
  const rows=[];
  for(const vid in field.dist){{
    const item=D.v[vid];
    if(!item.tg) continue;
    rows.push(vid);
  }}
  /* Сортировка по критичности: без оценки — по глубине, как в поле волны */
  rows.sort((a,b)=>(vOf(b)-vOf(a)) || (field.dist[a]-field.dist[b]));
  paneT.innerHTML = rows.length ? rows.map(vid=>{{
    const item=D.v[vid], n=counts[vid]||0;
    const chip = ('cl' in item)
      ? '<span class="chip" style="background:'+(D.crit[item.cl]||'#64748B')+
        '">'+esc(item.cl)+' '+item.V+'</span> ' : '';
    return '<div class="row" data-id="'+esc(vid)+'">'+chip+
      '<b>'+esc(item.n)+'</b><div class="sub">'+esc(item.nn)+' · '+
      esc(item.i)+' · '+esc(item.lt)+'</div>'+
      '<div class="sub">шагов '+field.dist[vid]+' · маршрутов '+
      n.toLocaleString('ru-RU')+'</div></div>';
  }}).join('') : '<div class="muted">Целевых объектов не достигнуто</div>';
  paneT.querySelectorAll('.row').forEach(r=>
    r.onclick=()=>pickTarget(r.dataset.id));
}}

function fillStages(){{
  if(!field){{ paneS.innerHTML='<div class="muted">Выберите точку входа ω</div>';
    return; }}
  const vector=buildKKA(entryId);
  paneS.innerHTML=vector.map(stage=>{{
    const p=stage.profile;
    let body;
    if(stage.reachable){{
      const item=D.v[stage.target];
      body='<div class="sub">ЦО: <b>'+esc(item.n)+'</b> · '+esc(item.nn)+'</div>'+
        '<div class="sub">'+stage.route.length+' шагов · маршрутов '+
        stage.count.toLocaleString('ru-RU')+
        (stage.V?' · V '+stage.V.toFixed(2):'')+'</div>';
    }} else {{
      body='<div class="sub">'+esc(stage.note)+'</div>';
    }}
    return '<div class="stage" style="border-left-color:'+p.col+'" '+
      (stage.reachable?'data-id="'+esc(stage.target)+'"':'')+'>'+
      '<h4 style="color:'+p.col+'">α'+p.n+' · '+esc(p.name)+'</h4>'+
      '<div class="sub">ПКА: '+esc(p.at)+' · '+esc(p.capec)+'</div>'+
      body+'<div class="sub">'+esc(p.res)+'</div></div>';
  }}).join('');
  paneS.querySelectorAll('.stage[data-id]').forEach(s=>
    s.onclick=()=>pickTarget(s.dataset.id));
}}

function showInfo(vid){{
  const item=D.v[vid];
  const rows=[['Узел', item.nn], ['Идентификатор', item.i],
    ['Наименование', item.n], ['Уровень', item.lt],
    ['Роль', item.r||'—'], ['Тип', item.t]];
  if(field && vid in field.dist){{
    rows.push(['Шагов от ω', field.dist[vid]]);
    rows.push(['Кратчайших маршрутов', (counts[vid]||0).toLocaleString('ru-RU')]);
  }}
  if('V' in item){{
    rows.push(['Критичность V', item.V+' — '+item.cl]);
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
  }}).join('');
}}

function pickTarget(vid){{
  selected=vid;
  route = field ? restoreRoute(field, vid) : [];
  paneT.querySelectorAll('.row').forEach(r=>
    r.classList.toggle('sel', r.dataset.id===vid));
  showInfo(vid); showRoute(); drawRoute();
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
  field=entryId?propagate(entryId):null;
  counts=field?countRoutes(field):{{}};
  selected=''; route=[];
  waveStat.textContent = field
    ? ('достигнуто '+Object.keys(field.dist).length+' вершин · глубина '+field.maxDepth)
    : '';
  drawField(); fillTargets();
  if(!paneS.hidden) fillStages();
  routeBox.innerHTML='<li class="muted">не выбран</li>';
  info.innerHTML='<dd class="muted">Выберите цель или щёлкните вершину</dd>';
}};
document.getElementById('clear').onclick=()=>{{ selected=''; route=[];
  paneT.querySelectorAll('.row').forEach(r=>r.classList.remove('sel'));
  drawRoute(); showRoute();
  info.innerHTML='<dd class="muted">Выберите цель или щёлкните вершину</dd>'; }};

if(D.ent.length){{ entrySel.value=D.ent[0][0]; }}
entrySel.onchange();
</script>
</body></html>
"""
