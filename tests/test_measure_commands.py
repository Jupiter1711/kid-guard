from datetime import datetime, timedelta

import pytest

from scripts import measure_commands
from server.models import Command, Device

START = datetime(2026, 12, 29, 7, 0)  # 14:00 giờ Việt Nam


@pytest.fixture
def add(db, child):
    def add(kind, delay, *, at=START, device="dev_1", name="PC của An"):
        if db.get(Device, device) is None:
            db.add(Device(id=device, child_id=child.id, name=name, fingerprint_hash="f"))
            db.flush()
        acked = None if delay is None else at + timedelta(seconds=delay)
        db.add(Command(device_id=device, type=kind, created_at=at, acked_at=acked))
        db.commit()

    return add


@pytest.fixture
def run(tmp_path, capsys):
    def run(since="2026-12-29 14:00"):
        code = measure_commands.main(["--db", str(tmp_path / "test.db"), "--since", since])
        return code, capsys.readouterr().out

    return run


def test_table_matches_hand_calculation(add, run):
    for i in range(1, 31):
        add("lock_now" if i % 2 else "unlock", i / 10)
    code, out = run()
    assert code == 0
    # 0,1 tới 3,0 giây: trung vị 1,55; p95 nội suy ở vị trí 27,55 là 2,855
    assert "| **Tất cả** | 30 | 0,10 | 1,55 | 2,85 | 3,00 | 30/30 |" in out
    assert "| Khóa ngay | 15 |" in out and "| Mở khóa | 15 |" in out
    assert "cần ít nhất" not in out


def test_slow_commands_are_kept_and_missing_ones_reported(add, run):
    add("add_minutes", 1)
    add("add_minutes", 58)
    add("lock_now", None)
    out = run()[1]
    assert "| Cộng giờ | 2 | 1,00 | 29,50 |" in out and "| 1/2 |" in out
    assert "không tính vào bảng: 1 lệnh" in out
    assert "Mới có 2 mẫu" in out


def test_other_commands_and_earlier_ones_are_left_out(add, run):
    add("wipe_data", 1)
    add("lock_now", 1, at=START - timedelta(minutes=1))
    assert run() == (1, "Chưa có lệnh khẩn nào trong khoảng thời gian này.\n")
    assert "| Khóa ngay | 1 |" in run("2026-12-29 13:59")[1]


def test_each_machine_has_its_own_table(add, run):
    add("lock_now", 1)
    add("lock_now", 2, device="dev_2", name="Laptop của An")
    out = run()[1]
    assert out.index("Máy: PC của An") < out.index("Máy: Laptop của An")
    assert out.count("| **Tất cả** | 1 |") == 2


def test_missing_database_is_reported_not_created(tmp_path, capsys):
    path = tmp_path / "khong-co.db"
    assert measure_commands.main(["--db", str(path)]) == 1
    assert "Không thấy database" in capsys.readouterr().out
    assert not path.exists()
