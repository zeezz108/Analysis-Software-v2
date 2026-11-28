"""
Общий граф угроз — граф компонентов всей топологии.

Чем отличается от графа одного узла
-----------------------------------
`views/threat_graph_view.py` рисует граф одного узла: вершины-компоненты
по уровням, метки ЦО и ТрО. Эталон для него — Grafy_1_ARM.jpg.
Он тоже открывается в браузере, разметку готовит `utils/node_graph_html.py`.

Здесь то же самое, но для всей сети сразу: каждый узел становится блоком,
блоки стоят друг под другом, а между ними идут физические связи —
единственные рёбра, выводящие угрозу за пределы узла. Эталон — общая схема
Obschaya_skhema.jpg, где маршрут χ3 спускается по стеку маршрутизатора,
пересекает кабель и поднимается по стеку сервера.

Почему схема открывается в браузере, а не в окне
------------------------------------------------
Раньше здесь было окно на холсте Tkinter. На восьми узлах это больше
четырёхсот вершин, и холст с ними не справлялся: ширину подписи приходится
угадывать, надписи наезжают, мелкий масштаб не читается.

Страница в браузере считает маршруты сама. Внутрь вкладывается список
смежности, а волновой алгоритм повторён на JavaScript, поэтому точку входа
ω и цель можно выбирать прямо там: щелчок по вершине сразу перестраивает
маршрут. Раскладка и разводка рёбер — в `utils/graph_layout.py`, разметка —
в `utils/graph_html.py`.

Страница самодостаточна: ни внешних библиотек, ни интернета. Её можно
распечатать в PDF или переслать файлом.
"""

import os
import tempfile
from tkinter import messagebox

from models.topology_graph import build_topology_graph
from utils.page_window import open_page
from utils.graph_html import build_graph_html

__all__ = ["show_threat_graph_all"]


def show_threat_graph_all(parent, board) -> None:
    """Строит общий граф угроз и открывает его в браузере.

    Args:
        parent: окно-владелец — нужно только для сообщений об ошибке
        board: схема сети
    """
    if not board.nodes:
        messagebox.showinfo("Общий граф угроз", "Нет узлов для анализа.")
        return

    try:
        graph = build_topology_graph(board)
        if not graph.vertices:
            messagebox.showinfo(
                "Общий граф угроз",
                "У узлов не заполнены компоненты — граф пуст.")
            return

        page = build_graph_html(graph, board, title="Общий граф угроз")

        path = os.path.join(tempfile.gettempdir(), "threat_graph.html")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(page)
        open_page(path, "Общий граф угроз")
    except Exception as exc:      # noqa: BLE001 — сообщаем пользователю
        messagebox.showerror(
            "Общий граф угроз",
            "Не удалось построить схему: " + str(exc))
