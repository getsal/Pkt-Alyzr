"""Result screen: six tables, a filter per table and a detail pane."""

from __future__ import annotations

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import DataTable, Footer, Input, Static, TabbedContent, TabPane

from ..data import INFERENCE_MARK, STYLE, Row, Table, clean
from .base import AppHeader, BaseScreen, WidthWarning

SORT_UP, SORT_DOWN = " ▲", " ▼"


class ReportTable(Vertical):
    """A DataTable showing the first rows of a filtered, sorted :class:`Table`."""

    def __init__(self, table: Table, **kwargs) -> None:
        super().__init__(**kwargs)
        self.table = table
        self.query_text = ""
        self.sort_column: int | None = None
        self.reverse = False
        self.rows: list[Row] = []
        self.match_count = 0

    def compose(self) -> ComposeResult:
        yield Static("", classes="table-status")
        yield DataTable(cursor_type="cell" if self.table.cell_cursor else "row", zebra_stripes=True,
                        fixed_columns=1 if self.table.cell_cursor else 0)
        yield Input(placeholder="Filter (all words must match). Enter: back to table, Esc: clear",
                    classes="filter")

    def on_mount(self) -> None:
        self.query_one(Input).display = False
        self.populate()

    @property
    def widget(self) -> DataTable:
        return self.query_one(DataTable)

    def populate(self) -> None:
        self.rows, self.match_count = self.table.view(self.query_text, self.sort_column, self.reverse)
        widget = self.widget
        column = widget.cursor_column
        widget.clear(columns=True)
        for i, c in enumerate(self.table.columns):
            title = c.title
            if i == self.sort_column:
                title += SORT_DOWN if self.reverse else SORT_UP
            widget.add_column(Text(title, style=f"bold {STYLE[c.kind]}" if c.kind else "bold"), key=str(i))
        for n, row in enumerate(self.rows):
            cells = []
            for col, value in zip(self.table.columns, row.cells):
                kind = col.kind
                if value.full.startswith(INFERENCE_MARK):
                    kind = "inference"
                elif row.kind:
                    kind = row.kind
                cells.append(Text(value.short(col.max_width), style=STYLE.get(kind, ""),
                                  justify="right" if col.numeric else "left"))
            widget.add_row(*cells, key=str(n))
        if self.table.cell_cursor and self.rows:
            widget.move_cursor(row=0, column=column)
        self.query_one(".table-status", Static).update(self.status())

    def status(self) -> Text:
        total = len(self.table.rows)
        text = f"{len(self.rows)} shown"
        if self.match_count > len(self.rows):
            text += f" (top {len(self.rows)} of {self.match_count} matches; filter or sort to see others)"
        if self.query_text:
            text += f" | filter '{clean(self.query_text)}': {self.match_count} of {total}"
        elif total != len(self.rows):
            text += f" | {total} rows"
        if not self.rows:
            text = "No rows match the filter." if total else self.table.empty
        if self.table.note:
            text += f"\n{self.table.note}"
        return Text(text, style="dim")

    def sort_by(self, column: int) -> None:
        if column == self.sort_column:
            self.reverse = not self.reverse
        else:
            self.sort_column = column
            self.reverse = self.table.columns[column].numeric  # biggest first for numbers
        self.populate()

    def current_detail(self) -> Text:
        widget = self.widget
        if not 0 <= widget.cursor_row < len(self.rows):
            return Text("Nothing selected.", style="dim")
        return self.rows[widget.cursor_row].detail(widget.cursor_column)

    # ------------------------------------------------------------ events
    def on_data_table_header_selected(self, event: DataTable.HeaderSelected) -> None:
        self.sort_by(event.column_index)

    def on_data_table_row_highlighted(self) -> None:
        self.screen.show_detail(self)

    def on_data_table_cell_highlighted(self) -> None:
        self.screen.show_detail(self)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.value != self.query_text:
            self.query_text = event.value
            self.populate()
            self.screen.show_detail(self)

    def on_input_submitted(self) -> None:
        self.widget.focus()

    def open_filter(self) -> None:
        box = self.query_one(Input)
        box.display = True
        box.focus()

    def close_filter(self) -> None:
        box = self.query_one(Input)
        box.value = ""
        box.display = False
        self.widget.focus()


class ResultScreen(BaseScreen):
    BINDINGS = [
        Binding("e", "export", "Export"),
        Binding("slash", "filter", "Filter", key_display="/"),
        Binding("s", "sort", "Sort"),
        Binding("r", "reverse", "Reverse"),
        Binding("d", "detail", "Detail"),
        Binding("tab", "cycle(1)", "Next tab", priority=True),
        Binding("shift+tab", "cycle(-1)", "Previous tab", show=False, priority=True),
        Binding("1", "tab(0)", "Tabs", key_display="1-6"),
        *[Binding(str(n + 1), f"tab({n})", show=False) for n in range(1, 6)],
        Binding("escape", "back", "Clear filter", show=False),
    ]

    def __init__(self, report: dict, tables: list[Table], path: str) -> None:
        super().__init__()
        self.report = report
        self.tables = tables
        self.path = path

    def compose(self) -> ComposeResult:
        yield AppHeader()
        yield WidthWarning(id="width-warning")
        legend = Text(no_wrap=True, overflow="ellipsis")
        legend.append("[O] observed", style=STYLE["observed"])
        legend.append("  [D] derived", style=STYLE["derived"])
        legend.append(f"  [I] {INFERENCE_MARK}inference = guess (confidence + evidence)", style=STYLE["inference"])
        legend.append(f"  | {clean(self.report['capture']['observed']['file'])}", style="dim")
        yield Static(legend, id="legend")
        with Horizontal(id="results"):
            with TabbedContent(id="tabs", initial=f"tab-{self.tables[0].key}"):
                for n, table in enumerate(self.tables, 1):
                    with TabPane(f"{n} {table.title}", id=f"tab-{table.key}"):
                        yield ReportTable(table, id=f"view-{table.key}")
            with VerticalScroll(id="detail"):
                yield Static("", id="detail-text")
        yield Footer(compact=True)

    def on_mount(self) -> None:
        self.call_after_refresh(self.focus_active)

    @property
    def active(self) -> ReportTable:
        key = self.query_one(TabbedContent).active.removeprefix("tab-") or self.tables[0].key
        return self.query_one(f"#view-{key}", ReportTable)

    def focus_active(self) -> None:
        view = self.active
        view.widget.focus()
        self.show_detail(view)

    def show_detail(self, view: ReportTable) -> None:
        if view is not self.active:
            return
        self.query_one("#detail-text", Static).update(view.current_detail())
        self.query_one("#detail", VerticalScroll).scroll_home(animate=False)

    def on_tabbed_content_tab_activated(self) -> None:
        self.focus_active()

    def action_tab(self, index: int) -> None:
        self.query_one(TabbedContent).active = f"tab-{self.tables[index].key}"
        self.focus_active()

    def action_cycle(self, step: int) -> None:
        keys = [t.key for t in self.tables]
        self.action_tab((keys.index(self.active.table.key) + step) % len(keys))

    def action_filter(self) -> None:
        self.active.open_filter()

    def action_back(self) -> None:
        view = self.active
        if view.query_one(Input).display:
            view.close_filter()
        else:
            view.widget.focus()

    def action_sort(self) -> None:
        view = self.active
        column = 0 if view.sort_column is None else (view.sort_column + 1) % len(view.table.columns)
        view.sort_by(column)
        self.show_detail(view)

    def action_reverse(self) -> None:
        view = self.active
        if view.sort_column is None:
            view.sort_column = 0
        view.sort_by(view.sort_column)
        self.show_detail(view)

    def action_detail(self) -> None:
        """Toggle keyboard focus between the table and the detail pane (for scrolling)."""
        pane = self.query_one("#detail", VerticalScroll)
        if pane.has_focus:
            self.active.widget.focus()
        else:
            pane.focus()

    def action_export(self) -> None:
        self.app.export_report(self.report, self.path)
