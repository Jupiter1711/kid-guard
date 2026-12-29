"""Hộp thoại của khay phải mở từ vòng lặp Tk, không mở trong hàm xử lý menu của pystray."""

import importlib
import sys
import threading
from unittest.mock import MagicMock, Mock, patch

import pytest

from agent import ipc


class Root:
    """Tk giả: `after` xếp hàng, `mainloop` chạy hàng đó tới khi `destroy`."""

    def __init__(self):
        self.jobs = []
        self.alive = True
        self.withdraw = Mock()

    def after(self, _delay, job):
        self.jobs.append(job)

    def destroy(self):
        self.alive = False

    def mainloop(self):
        while self.alive:
            job = self.jobs.pop(0)
            try:
                job()
            except KeyError:
                pass  # Tk báo lỗi của callback rồi chạy tiếp


@pytest.fixture
def run_tray():
    """Chạy khay với `use_menu(menu)` ở luồng của biểu tượng, trả về (hộp, luồng) theo thứ tự mở."""
    fakes = {name: MagicMock() for name in ("pystray", "PIL", "tkinter")}
    fakes["pystray"].MenuItem = lambda text, action: (text, action)
    fakes["pystray"].Menu = lambda *items: dict(items)
    with patch.dict(sys.modules, fakes | {"ipc": ipc}):
        sys.modules.pop("agent.tray", None)
        tray = importlib.import_module("agent.tray")
        sys.modules.pop("agent.tray", None)

    def run(use_menu, dialog=None):
        opened = []
        icon = Mock()
        icon.run = lambda _setup: use_menu(icon.menu, opened)

        def show(kind):
            opened.append((kind, threading.current_thread()))
            if dialog:
                dialog(kind)

        with (
            patch.object(tray.pystray, "Icon", return_value=icon),
            patch.object(tray.tk, "Tk", Root),
            patch.object(tray, "dialog", show),
        ):
            tray.main()
        return opened

    return run


def wait_until(ready):
    pause = threading.Event()
    for _ in range(500):
        if ready():
            return
        pause.wait(0.01)
    raise AssertionError("hộp thoại không mở")


def test_dialogs_open_outside_the_menu_handler(run_tray):
    def use_menu(menu, opened):
        for number, text in enumerate(("Xin thêm giờ", "Báo chặn nhầm", "Phản hồi"), 1):
            menu[text]()
            wait_until(lambda count=number: len(opened) == count)

    opened = run_tray(use_menu)
    assert [kind for kind, _ in opened] == ["extra_time", "false_block", "responses"]
    assert {thread for _, thread in opened} == {threading.current_thread()}


def test_menu_still_works_after_a_dialog_fails(run_tray):
    def use_menu(menu, opened):
        menu["Hôm nay em đã dùng gì?"]()
        wait_until(lambda: len(opened) == 1)
        menu["Xin thêm giờ"]()
        wait_until(lambda: len(opened) == 2)

    def dialog(kind):
        if kind == "today":
            raise KeyError("blocks")

    assert [kind for kind, _ in run_tray(use_menu, dialog)] == ["today", "extra_time"]


def test_tray_exits_with_its_icon_so_the_service_can_restart_it(run_tray):
    assert run_tray(lambda _menu, _opened: None) == []
