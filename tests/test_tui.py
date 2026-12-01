"""TUI tests driven by Textual's Pilot, plus the progress / cancel hooks and the data layer."""

from __future__ import annotations

import json
import random
import shutil
import subprocess
import threading
import tomllib
import zipfile
from pathlib import Path

import pytest
from textual.widgets import DataTable, Input, OptionList, Static

import ics_pcap_analyzer.tui.screens.loading as loading_module
from ics_pcap_analyzer import cli
from ics_pcap_analyzer.analyzer import analyze_file
from ics_pcap_analyzer.progress import AnalysisCancelled
from ics_pcap_analyzer.report import build_report
from ics_pcap_analyzer.tui import recent
from ics_pcap_analyzer.tui.app import IcsPcapApp
from ics_pcap_analyzer.tui.assets import (ASSETS_DIR, Art, load_animation, load_title, load_title_colors,
                                          read_art, scroll_window)
from ics_pcap_analyzer.tui.effects import EFFECTS
from ics_pcap_analyzer.tui.data import ROW_LIMIT, Cell, Column, Row, Table, build_tables, clean
from ics_pcap_analyzer.tui.screens.dialogs import ExportScreen, HelpScreen
from ics_pcap_analyzer.tui.screens.loading import LoadingScreen
from ics_pcap_analyzer.tui.screens.results import ReportTable, ResultScreen
from ics_pcap_analyzer.tui.screens.start import CaptureTree, StartScreen, parse_path
from ics_pcap_analyzer.tui.widgets import LoadingAnimation, TitleArt

from helpers import EWS, HMI, PLC, Conv, mbap, s7_job, tpkt_cotp_dt, write

SIZE = (130, 40)


@pytest.fixture
def capture(tmp_path):
    c = Conv(HMI, PLC, 40001, 502).handshake()
    for i in range(8):
        c.req(mbap(i, 1, b"\x03\x00\x00\x00\x02"), dt=1.0)
        c.resp(mbap(i, 1, b"\x03\x04\x00\x01\x00\x02"), dt=0.01)
    e = Conv(EWS, PLC, 40100, 102, t0=1_700_000_005.0).handshake()
    e.req(tpkt_cotp_dt(s7_job(b"\x29" + b"\x00" * 9)))
    return write(tmp_path / "plant.pcap", c.pkts + e.pkts)


def make_app(tmp_path, **kwargs) -> IcsPcapApp:
    kwargs.setdefault("browse_root", tmp_path)
    return IcsPcapApp(recent_path=tmp_path / "config" / "recent.json", **kwargs)


async def wait_for(pilot, condition, timeout: float = 10.0):
    for _ in range(int(timeout / 0.02)):
        if condition():
            return
        await pilot.pause(0.02)
    raise AssertionError("timed out")


async def open_results(pilot, app):
    await wait_for(pilot, lambda: isinstance(app.screen, ResultScreen))
    await pilot.pause()
    return app.screen


async def exports_done(pilot, app):
    await wait_for(pilot, lambda: all(w.is_finished for w in app.workers if w.group == "export"))


def text_of(widget: Static) -> str:
    return str(widget.render())


# ------------------------------------------------------------------ hooks
def test_progress_and_cancel_hooks(capture):
    seen = []
    an = analyze_file(str(capture), progress=seen.append)
    assert seen[0].stage == "reading" and seen[0].packets == 1
    last = seen[-1]
    assert last.stage == "finalizing" and last.packets == an.packets and last.bytes == an.bytes
    assert last.file_pos == last.file_size == capture.stat().st_size
    assert all(0 < p.file_pos <= p.file_size for p in seen)

    flag = threading.Event()
    with pytest.raises(AnalysisCancelled):
        analyze_file(str(capture), progress=lambda _p: flag.set(), cancel=flag)
    with pytest.raises(AnalysisCancelled):
        build_report(an, cancel=flag)


def test_report_is_the_same_with_and_without_hooks(capture):
    plain = build_report(analyze_file(str(capture)))
    hooked = build_report(analyze_file(str(capture), progress=lambda _p: None, cancel=threading.Event()),
                          cancel=threading.Event())
    plain.pop("tool"), hooked.pop("tool")
    assert plain == hooked


# ------------------------------------------------------------------ command line
@pytest.mark.parametrize("argv, expected", [([], None), (["tui"], None), (["tui", "x.pcap"], "x.pcap")])
def test_cli_starts_tui(monkeypatch, argv, expected):
    import ics_pcap_analyzer.tui as tui

    calls = []
    monkeypatch.setattr(tui, "run_tui", lambda path: calls.append(path) or 0)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True, raising=False)
    assert cli.main(argv) == 0 and calls == [expected]


def test_cli_tui_needs_a_terminal(capsys):
    assert cli.main([]) == 2
    assert "interactive terminal" in capsys.readouterr().err


# ------------------------------------------------------------------ screens
async def test_start_screen(tmp_path, capture):
    (tmp_path / "notes.txt").write_text("x")
    (tmp_path / "b.PCAPNG").write_bytes(b"x")
    (tmp_path / ".hidden.pcap").write_bytes(b"x")
    app = make_app(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause(0.3)
        assert isinstance(app.screen, StartScreen)
        title = app.screen.query_one(TitleArt)
        assert not title.compact
        art = (ASSETS_DIR / "title.txt").read_text(encoding="utf-8").splitlines()
        shown = [title.render_line(y).text for y in range(title.size.height)]
        assert shown == art  # literally, including : . ' (never parsed as markup)
        assert len(shown) == 12 and shown[0] == "/" * 98 and "'########::" in shown[2]
        colors = {}
        for y in range(title.size.height):
            for segment in title.render_line(y):
                for ch in segment.text:
                    colors.setdefault(ch, set()).add(segment.style.color)
        assert len(colors["#"]) == 1  # the letters have their own colour, unlike the frame
        for ch in ":.'/":
            assert len(colors[ch]) == 1 and colors[ch] != colors["#"]
        assert "Pkt-Alyzr" in text_of(app.screen.query_one("#app-header", Static))
        assert app.title == "Pkt-Alyzr"
        assert not app.screen.query_one("#width-warning").display
        tree = app.screen.query_one(CaptureTree)
        assert sorted(str(n.label) for n in tree.root.children) == ["b.PCAPNG", "plant.pcap"]
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        await pilot.press("escape")
        await pilot.press("o")
        assert app.screen.query_one("#path", Input).has_focus
        await pilot.press("escape", "q")
    assert not app.is_running


async def test_narrow_terminal_warning_and_compact_title(tmp_path):
    app = make_app(tmp_path)
    async with app.run_test(size=(60, 24)) as pilot:
        await pilot.pause()
        warning = app.screen.query_one("#width-warning", Static)
        assert warning.display and "60 columns" in text_of(warning)
        assert app.screen.query_one(TitleArt).compact
        await pilot.resize_terminal(130, 40)
        await pilot.pause(0.2)
        assert not warning.display and not app.screen.query_one(TitleArt).compact


async def test_bad_paths_show_an_error(tmp_path):
    (tmp_path / "fake.pcap").write_text("not a capture")
    app = make_app(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        for typed, message in (("missing.pcap", "File not found"), (str(tmp_path / "fake.pcap"), "Not a pcap")):
            box = app.screen.query_one("#path", Input)
            box.focus()
            box.value = typed
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, StartScreen)
            assert message in text_of(app.screen.query_one("#start-error", Static))


async def test_corrupt_capture_returns_to_start(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 3)
    app = make_app(tmp_path, initial_file=str(bad))
    async with app.run_test(size=SIZE) as pilot:
        await wait_for(pilot, lambda: isinstance(app.screen, StartScreen)
                       and text_of(app.screen.query_one("#start-error", Static)) != "")
    assert not (tmp_path / "config" / "recent.json").exists()


async def test_typed_path_analysis_tabs_filter_sort_detail(tmp_path, capture):
    app = make_app(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        box = app.screen.query_one("#path", Input)
        box.focus()
        box.value = f"'{capture}'"
        await pilot.press("enter")
        screen = await open_results(pilot, app)
        assert recent.load(app.recent_path) == [str(capture)]
        assert screen.active.table.key == "summary"

        for key, name in zip("123456", ["summary", "devices", "flows", "protocols", "matrix", "suspicious"]):
            await pilot.press(key)
            assert screen.active.table.key == name
            assert screen.active.widget.row_count > 0 and screen.active.widget.has_focus
        await pilot.press("tab")
        assert screen.active.table.key == "summary"
        await pilot.press("shift+tab")
        assert screen.active.table.key == "suspicious"

        await pilot.press("2")
        view = screen.active
        assert view.widget.row_count == 3
        await pilot.press("slash", *"plc", "enter")
        assert view.widget.has_focus and view.widget.row_count >= 1
        await pilot.press("slash")
        view.query_one(Input).value = PLC[0]
        await pilot.pause()
        assert view.widget.row_count >= 1
        view.query_one(Input).value = "no-such-device q1"
        await pilot.pause()
        assert view.widget.row_count == 0
        assert "No rows match" in text_of(view.query_one(".table-status", Static))
        await pilot.press("escape")
        assert view.widget.row_count == 3 and not view.query_one(Input).display

        # sorting: first column (IP), then reversed
        await pilot.press("s")
        assert [r.cells[0].full for r in view.rows] == [HMI[0], PLC[0], EWS[0]]
        await pilot.press("r")
        assert [r.cells[0].full for r in view.rows] == [EWS[0], PLC[0], HMI[0]]

        detail = text_of(screen.query_one("#detail-text", Static))
        assert f"Device {EWS[0]}" in detail
        for expected in ("INFERENCE (not a fact)", "confidence:", "evidence:", "OBSERVED", "DERIVED"):
            assert expected in detail
        await pilot.press("down")
        assert f"Device {PLC[0]}" in text_of(screen.query_one("#detail-text", Static))
        await pilot.press("d")
        assert screen.query_one("#detail").has_focus
        await pilot.press("d")
        assert view.widget.has_focus

        await pilot.press("5", "right", "right", "right")
        assert "Directed traffic" in text_of(screen.query_one("#detail-text", Static))

        await pilot.press("o")
        await pilot.pause()
        assert isinstance(app.screen, StartScreen) and len(app.screen_stack) == 2
        assert app.screen.query_one(OptionList).option_count == 1


async def test_open_from_tree_and_recent(tmp_path, capture):
    app = make_app(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause(0.3)
        await pilot.press("down", "enter")
        await open_results(pilot, app)
        await pilot.press("o")
        await pilot.pause()
        app.screen.query_one(OptionList).focus()
        await pilot.press("down", "enter")
        screen = await open_results(pilot, app)
        assert screen.path == str(capture)


async def test_export_matches_cli(tmp_path, capture):
    app = make_app(tmp_path, initial_file=str(capture))
    json_out, md_out = tmp_path / "out" / "r.json", tmp_path / "out" / "r.md"
    async with app.run_test(size=SIZE) as pilot:
        await open_results(pilot, app)
        await pilot.press("e")
        dialog = app.screen
        assert isinstance(dialog, ExportScreen)
        dialog.query_one("#export-json", Input).value = str(capture)
        await pilot.press("enter")
        assert app.screen is dialog and "Refusing" in text_of(dialog.query_one("#export-error", Static))
        dialog.query_one("#export-json", Input).value = str(json_out)
        dialog.query_one("#export-md", Input).value = str(md_out)
        dialog.query_one("#export-json", Input).focus()
        await pilot.press("enter")
        await wait_for(pilot, lambda: md_out.exists() and json_out.exists())
        await exports_done(pilot, app)

        # existing files need a second confirmation
        json_out.write_text("old")
        await pilot.press("e")
        dialog = app.screen
        dialog.query_one("#export-json", Input).value = str(json_out)
        dialog.query_one("#export-md", Input).value = ""
        dialog.query_one("#export-json", Input).focus()
        await pilot.press("enter")
        assert app.screen is dialog and json_out.read_text() == "old"
        await pilot.press("enter")
        await wait_for(pilot, lambda: json_out.read_text() != "old")
        await exports_done(pilot, app)

    cli_json, cli_md = tmp_path / "cli.json", tmp_path / "cli.md"
    assert cli.main(["analyze", str(capture), "-q", "--json", str(cli_json), "--md", str(cli_md)]) == 0
    a, b = json.loads(json_out.read_text()), json.loads(cli_json.read_text())
    a.pop("tool"), b.pop("tool")
    assert a == b

    def body(p):
        return [x for x in p.read_text().splitlines() if not x.startswith("Generated by")]

    assert body(md_out) == body(cli_md)


@pytest.mark.parametrize("how", ["escape", "quit"])
async def test_cancel_stops_the_worker(tmp_path, capture, monkeypatch, how):
    started, stopped = threading.Event(), threading.Event()

    def slow_analysis(path, progress=None, cancel=None):
        started.set()
        cancelled = cancel.wait(10)
        if cancelled:
            stopped.set()
        raise AnalysisCancelled()

    monkeypatch.setattr(loading_module, "analyze_file", slow_analysis)
    app = make_app(tmp_path, initial_file=str(capture))
    async with app.run_test(size=SIZE) as pilot:
        await wait_for(pilot, started.is_set)
        assert isinstance(app.screen, LoadingScreen)
        await pilot.press("o")  # ignored while analysing
        assert isinstance(app.screen, LoadingScreen)
        if how == "escape":
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, StartScreen)
        else:
            await pilot.press("q")
        if how == "escape":
            await wait_for(pilot, stopped.is_set)
    assert stopped.wait(5)
    assert recent.load(app.recent_path) == []


async def test_loading_screen_shows_progress(tmp_path, capture, monkeypatch):
    release = threading.Event()

    def paused_analysis(path, progress=None, cancel=None):
        result = analyze_file(path, progress=progress, cancel=cancel)
        release.wait(10)
        return result

    monkeypatch.setattr(loading_module, "analyze_file", paused_analysis)
    app = make_app(tmp_path, initial_file=str(capture))
    async with app.run_test(size=SIZE) as pilot:
        await wait_for(pilot, lambda: isinstance(app.screen, LoadingScreen))
        screen = app.screen
        await wait_for(pilot, lambda: "File read" in text_of(screen.query_one("#loading-stats", Static)))
        stats = text_of(screen.query_one("#loading-stats", Static))
        assert "Packets: " in stats and "Elapsed" in stats
        animation = screen.query_one(LoadingAnimation)
        first = animation.step
        await wait_for(pilot, lambda: animation.step != first)
        await pilot.press("question_mark")  # a dialog on top must not block the result
        release.set()
        await open_results(pilot, app)


async def test_hostile_strings_are_shown_literally(tmp_path, capture):
    app = make_app(tmp_path, initial_file=str(capture))
    async with app.run_test(size=SIZE) as pilot:
        screen = await open_results(pilot, app)
        report = screen.report
        report["devices"][0]["derived"]["hostnames"] = [{"name": "[/bold]\x1b[2J[@click=app.quit]x", "sources": ["dns"]}]
        app.switch_screen(ResultScreen(report, build_tables(report), str(capture)))
        screen = await open_results(pilot, app)
        await wait_for(pilot, lambda: app.screen.query(ReportTable))
        await pilot.press("2")
        detail = text_of(app.screen.query_one("#detail-text", Static))
        assert "[/bold]" in detail and "\x1b" not in detail
        row = app.screen.active.widget.get_row_at(0)
        assert not any("\x1b" in str(c) for c in row)


# ------------------------------------------------------------------ loading effects
@pytest.mark.parametrize("name, height", [("robot", 5), ("barcode", 5), ("balloon", 7), ("train", 8)])
async def test_each_effect_moves(tmp_path, capture, monkeypatch, name, height):
    assets = tmp_path / "assets"
    shutil.copytree(ASSETS_DIR, assets)
    config = assets / "loading.toml"
    config.write_text(config.read_text().replace('mode = "random"', f'mode = "{name}"'))
    release = threading.Event()

    def blocked(path, progress=None, cancel=None):
        release.wait(10)
        raise AnalysisCancelled()

    monkeypatch.setattr(loading_module, "analyze_file", blocked)
    app = make_app(tmp_path, initial_file=str(capture), assets_dir=assets)
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_for(pilot, lambda: isinstance(app.screen, LoadingScreen))
        await pilot.pause()
        animation = app.screen.query_one(LoadingAnimation)
        assert animation.animation.mode == name and animation.size.height == height
        assert animation.region.bottom <= 29  # fully visible above the footer

        def picture():
            return [animation.render_line(y).text for y in range(height)]

        start = animation.step
        await wait_for(pilot, lambda: animation.step >= start + 2)  # the real timer runs
        animation.timer.pause()
        animation.step = 1 if name == "balloon" else 20  # balloons stand still between rise and departure
        animation._show()
        await pilot.pause()
        before = picture()
        for _ in range(4):
            animation.tick()
        await pilot.pause()
        assert picture() != before and any(line.strip() for line in picture())
        release.set()
        await pilot.press("escape")


def effect(name: str):
    files = {"robot": "robot.txt", "barcode": "barcode.txt", "balloon": "balloon.txt", "train": "train_small.txt"}
    return EFFECTS[name](read_art(ASSETS_DIR / "loading" / files[name]).lines, random.Random(1))


def test_robots_wave_without_changing_height():
    robots = effect("robot")
    frames = [robots.frame(t, 100) for t in range(16)]
    assert all(len(f) == 5 and len({len(x) for x in f}) == 1 for f in frames)
    antennas = {tuple(row.find("_|_", i * 7, i * 7 + 7) >= 0 for i in range(12)) for row in (f[0] for f in frames)}
    assert len(antennas) > 3  # robots crouch at different times
    assert all(f[4] == frames[0][4] for f in frames)  # the feet stay on the ground
    assert len({f[2][:7] for f in frames}) > 1 and "[A]" in "".join(x for f in frames for x in f)


def test_barcode_keeps_its_size_and_word():
    bars = effect("barcode")
    frames = [bars.frame(t, 100) for t in range(60)]
    assert all(len(f) == 5 and {len(x) for x in f} == {bars.width} and len(set(f[:4])) == 1 for f in frames)
    assert len({f[0] for f in frames}) == 60
    captions = ["".join(c for c in f[4] if c.isalpha() or c == ".") for f in frames]
    assert set(captions) == {"Analyzing..."} and len({f[4].index("A") for f in frames}) > 1


def test_balloons_rise_together_and_leave_from_the_right():
    balloons = effect("balloon")
    art = balloons.art
    assert balloons.count == 12
    assert balloons.frame(0, 100)[-1].strip()  # only the tops are visible, at the bottom
    assert not "".join(balloons.frame(0, 100)[:-1]).strip()
    full = balloons.height - 1
    assert balloons.frame(full, 100) == art
    first = balloons.height + 10 + 1  # one tick after the first departure
    assert [balloons.offset(i, first) for i in (0, 10, 11)] == [0, 0, -1]
    later = balloons.frame(first + 8, 100)
    assert later[1][:6] == art[1][:6] and not "".join(row[66:] for row in later).strip()
    assert not "".join(balloons.frame(balloons.period - 1, 100)).strip()
    assert balloons.frame(balloons.period + full, 100) == art


def test_train_leaves_to_the_left_with_smoke():
    train = effect("train")
    assert train.position(0, 100) == 100
    frame = train.frame(20, 100)
    left = train.position(20, 100)
    assert frame[5][left:] == train.body[1][:100 - left]
    smoke = "".join(frame[:4])
    assert "o" in smoke and "\u00b0" in smoke
    cycle = (100 + train.width) // 2
    assert -train.width <= train.position(cycle, 100) < 0  # leaving on the left
    assert 90 < train.position(cycle + 2, 100) <= 100  # back from the right
    assert all(len(x) == 100 for x in frame)


def test_random_and_fixed_selection(tmp_path):
    seen = {load_animation(ASSETS_DIR, random.Random(seed)).mode for seed in range(60)}
    assert seen == {"robot", "barcode", "balloon", "train"}
    shutil.copytree(ASSETS_DIR, tmp_path / "a")
    config = tmp_path / "a" / "loading.toml"
    config.write_text('mode = "random"\ncandidates = ["balloon", "nope"]\n')
    assert {load_animation(tmp_path / "a").mode for _ in range(10)} == {"balloon"}
    (tmp_path / "a" / "loading" / "balloon.txt").unlink()
    assert load_animation(tmp_path / "a").mode == "frames"
    config.write_text('mode = "robot"\n[robot]\nfps = 99\n')
    chosen = load_animation(tmp_path / "a")
    assert (chosen.mode, chosen.fps) == ("robot", 30)


def test_title_colors(tmp_path):
    assert load_title_colors() == ("bold bright_cyan", "grey37")
    (tmp_path / "title.toml").write_text('text = "#ff8800"\nframe = "not a colour at all"\n')
    assert load_title_colors(tmp_path) == ("#ff8800", "grey37")


# ------------------------------------------------------------------ table widths
def test_short_headers_and_status_values(capture):
    report = build_report(analyze_file(str(capture)))
    report["flows"][0]["derived"]["protocol_status"] = "suspected (port-only)"
    report["capture"]["derived"]["protocols"][0]["status"] = "unidentified"
    tables = {t.key: t for t in build_tables(report)}
    assert [c.label for c in tables["flows"].columns][:7] == ["A", "B", "L4", "Proto", "St", "Pkts", "Bytes"]
    assert tables["flows"].rows[0].cells[4].full == "port?"
    assert tables["flows"].view("suspected")[1] == 1
    assert tables["protocols"].rows[0].cells[1].full == "?"
    assert {r.cells[1].full for r in tables["summary"].rows} <= {"O", "D", "I", "note"}
    for key in ("flows", "protocols"):
        assert "port? = port only" in tables[key].note
    assert report["flows"][0]["derived"]["protocol_status"] == "suspected (port-only)"  # the report is untouched


async def test_short_columns_are_narrow(tmp_path, capture):
    app = make_app(tmp_path, initial_file=str(capture))
    async with app.run_test(size=SIZE) as pilot:
        screen = await open_results(pilot, app)
        await pilot.press("3")
        await pilot.pause()
        widths = {str(c.label): c.content_width for c in screen.active.widget.columns.values()}
        assert widths["[O] L4"] <= 6 and widths["[D] St"] <= 6 and widths["[O] Pkts"] <= 8


# ------------------------------------------------------------------ data layer
def test_large_table_is_capped_and_filter_searches_everything():
    rows = [Row([Cell(f"host{i}", i)], lambda _c: None) for i in range(ROW_LIMIT * 3)]
    table = Table("t", "T", [Column("n", "observed", True)], rows)
    shown, matches = table.view()
    assert len(shown) == ROW_LIMIT and matches == ROW_LIMIT * 3
    shown, matches = table.view(f"host{ROW_LIMIT * 3 - 1}")
    assert matches == 1 and shown[0].cells[0].sort == ROW_LIMIT * 3 - 1
    assert table.view(sort=0, reverse=True)[0][0].cells[0].sort == ROW_LIMIT * 3 - 1


def test_inferences_are_always_marked_with_confidence_and_evidence(capture):
    report = build_report(analyze_file(str(capture)))
    tables = {t.key: t for t in build_tables(report)}
    for table in tables.values():
        for i, column in enumerate(table.columns):
            if column.kind == "inference":
                assert column.title.startswith("[I]")
                assert all(r.cells[i].full == "-" or r.cells[i].full.startswith("≈ ") for r in table.rows)
    for key in ("devices", "flows", "suspicious"):
        for row in tables[key].rows:
            detail = row.detail(0).plain
            assert "INFERENCE (not a fact)" in detail and "confidence:" in detail and "evidence:" in detail
    assert clean("a\x1b[31mb\nc") == "a�[31mb c"


# ------------------------------------------------------------------ assets, recent files
def test_assets_are_read_from_files(tmp_path):
    assert (load_title().width, load_title().height) == (98, 12)
    shutil.copytree(ASSETS_DIR / "loading", tmp_path / "default" / "loading")
    (tmp_path / "default" / "loading.toml").write_text('mode = "scroll"\n')
    train = load_animation(tmp_path / "default")
    assert train.mode == "scroll" and train.direction == "left" and (train.width, train.height) == (96, 6)
    (tmp_path / "loading").mkdir()
    assert load_title(tmp_path).lines == ("Pkt-Alyzr",)
    assert load_animation(tmp_path).frames[0].lines
    (tmp_path / "title.txt").write_text("﻿NEW\r\n\tx\x1b\r\n\r\n", encoding="utf-8")
    (tmp_path / "loading" / "frame_02.txt").write_text("two")
    (tmp_path / "loading" / "frame_01.txt").write_text("one")
    (tmp_path / "loading.toml").write_text("fps = 500\nloop = false\n")
    assert load_title(tmp_path).lines == ("NEW", "        x")
    anim = load_animation(tmp_path)
    assert [f.lines[0] for f in anim.frames] == ["one", "two"] and anim.fps == 30 and not anim.loop
    (tmp_path / "loading.toml").write_text("fps = [broken")
    assert load_animation(tmp_path).fps == 6


@pytest.mark.parametrize("frames", [1, 3])
async def test_replaced_art_single_or_multiple_frames_and_too_wide(tmp_path, capture, monkeypatch, frames):
    assets = tmp_path / "assets"
    shutil.copytree(ASSETS_DIR, assets)
    for old in (assets / "loading").glob("frame_*.txt"):
        old.unlink()
    for i in range(frames):
        (assets / "loading" / f"frame_{i}.txt").write_text(f"{i}" * 300)
    (assets / "loading.toml").write_text('mode = "frames"\nfps = 30\nloop = false\n')
    (assets / "title.txt").write_text("W" * 300)
    release = threading.Event()

    def blocked(path, progress=None, cancel=None):
        release.wait(10)
        raise AnalysisCancelled()

    monkeypatch.setattr(loading_module, "analyze_file", blocked)
    app = make_app(tmp_path, assets_dir=assets)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        assert app.screen.query_one(TitleArt).compact
        app.analyze(str(capture))
        await wait_for(pilot, lambda: isinstance(app.screen, LoadingScreen))
        await pilot.pause(0.3)
        animation = app.screen.query_one(LoadingAnimation)
        assert animation.index == frames - 1  # loop=false stops on the last frame
        assert animation.size.width <= SIZE[0] and animation.size.height == 1
        release.set()
        await pilot.press("escape")


async def test_train_scrolls_left_and_repeats(tmp_path, capture, monkeypatch):
    release = threading.Event()

    def blocked(path, progress=None, cancel=None):
        release.wait(10)
        raise AnalysisCancelled()

    monkeypatch.setattr(loading_module, "analyze_file", blocked)
    assets = tmp_path / "assets"
    shutil.copytree(ASSETS_DIR, assets)
    (assets / "loading.toml").write_text('mode = "scroll"\nfile = "train.txt"\nspeed = 24\n')
    app = make_app(tmp_path, initial_file=str(capture), assets_dir=assets)
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_for(pilot, lambda: isinstance(app.screen, LoadingScreen))
        await pilot.pause()
        train = app.screen.query_one(LoadingAnimation)
        assert train.scrolling and train.size.width == 100 and train.size.height == 6
        train.timer.pause()  # drive the ticks by hand

        def picture():
            return [train.render_line(y).text for y in range(6)]

        train.step = 0
        assert train.position == 100  # just outside the right edge
        for _ in range(40):
            train.tick()
        await pilot.pause()
        x, before = train.position, picture()
        for _ in range(5):
            train.tick()
        await pilot.pause()
        moved, after = x - train.position, picture()
        assert moved > 0 and before != after
        assert all(a[:-moved] == b[moved:] for a, b in zip(after, before))  # same picture, further left
        cycle = 100 + train.animation.width
        train.step = int((cycle - 1) * train.rate / train.animation.speed)
        assert -train.animation.width <= train.position < 0  # leaving on the left
        train.step = int((cycle + 5) * train.rate / train.animation.speed) + 1
        assert 90 < train.position < 100  # entered again from the right
        await pilot.resize_terminal(60, 30)
        await pilot.pause()
        assert train.size.width == 60 and all(len(line) == 60 for line in picture())
        release.set()
        await pilot.press("escape")


def test_scroll_window_and_config(tmp_path):
    art = Art(("ab", "abcd"))
    assert scroll_window(art, 0, 6) == ["ab    ", "abcd  "]
    assert scroll_window(art, -2, 4) == ["    ", "cd  "]
    assert scroll_window(art, 4, 6) == ["    ab", "    ab"]
    assert scroll_window(Art(("\u3042\u3044",)), -1, 4) == [" \u3044 "]
    (tmp_path / "loading").mkdir()
    (tmp_path / "loading" / "frame_1.txt").write_text("frame")
    (tmp_path / "loading" / "ship.txt").write_text("ship")
    (tmp_path / "loading.toml").write_text('mode = "scroll"\nfile = "ship.txt"\ndirection = "right"\nspeed = 5\n')
    anim = load_animation(tmp_path)
    assert (anim.mode, anim.direction, anim.speed, anim.frames[0].lines) == ("scroll", "right", 5.0, ("ship",))
    (tmp_path / "loading.toml").write_text('mode = "scroll"\nfile = "missing.txt"\n')
    assert load_animation(tmp_path).mode == "frames" and load_animation(tmp_path).frames[0].lines == ("frame",)


def test_commands_and_aliases(monkeypatch, capsys):
    root = Path(__file__).parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    assert project["name"] == "pktalyzr"
    scripts = project["scripts"]
    assert set(scripts) == {"pkt-alz", "pktalyzr", "ot-skop", "ics-pcap"} and len(set(scripts.values())) == 1
    for name in scripts:  # whatever the command was called, the help only names pkt-alz
        monkeypatch.setattr(cli.sys, "argv", [f"/x/bin/{name}"])
        with pytest.raises(SystemExit):
            cli.main(["--help"])
        shown = capsys.readouterr().out
        assert shown.startswith("usage: pkt-alz") and "ot-skop" not in shown and "ics-pcap" not in shown


def test_recent_files(tmp_path):
    store = tmp_path / "c" / "recent.json"
    assert recent.load(store) == []
    for i in range(12):
        recent.add(store, f"/x/{i}.pcap")
    recent.add(store, "/x/5.pcap")
    files = recent.load(store)
    assert files[0] == "/x/5.pcap" and len(files) == recent.MAX_RECENT and files.count("/x/5.pcap") == 1
    store.write_text("{broken")
    assert recent.load(store) == []
    assert recent.default_path() == Path.home() / ".config" / "pkt-alz" / "recent.json"


def test_old_recent_list_is_still_read(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    old = tmp_path / ".config" / "ics-pcap" / "recent.json"
    recent.add(old, "/x/old.pcap")
    new = recent.default_path()
    assert recent.load(new) == ["/x/old.pcap"]
    recent.add(new, "/x/new.pcap")
    assert recent.load(new) == ["/x/new.pcap", "/x/old.pcap"]


def test_parse_path(tmp_path):
    spaced = tmp_path / "a b.pcap"
    spaced.write_bytes(b"x")
    escaped = str(spaced).replace(" ", "\\ ")
    for typed in (str(spaced), escaped, f"'{spaced}'", f'  "{spaced}" '):
        assert parse_path(typed) == str(spaced)


@pytest.mark.skipif(not shutil.which("uv"), reason="uv not available")
def test_package_data_is_in_wheel(tmp_path):
    root = Path(__file__).parent.parent
    subprocess.run(["uv", "build", "--wheel", "--out-dir", str(tmp_path)], cwd=root, check=True, capture_output=True)
    names = zipfile.ZipFile(next(tmp_path.glob("*.whl"))).namelist()
    base = "ics_pcap_analyzer/"
    for wanted in ("tui/assets/title.txt", "tui/assets/loading.toml", "tui/assets/loading/frame_01.txt",
                   "tui/assets/loading/train.txt", "tui/assets/title.toml",
                   "tui/assets/loading/robot.txt", "tui/assets/loading/barcode.txt",
                   "tui/assets/loading/balloon.txt", "tui/assets/loading/train_small.txt",
                   "tui/app.tcss", "data/oui.tsv"):
        assert base + wanted in names
