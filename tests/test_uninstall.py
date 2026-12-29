"""Gỡ cài đặt bằng mật khẩu phụ huynh (F4): phía server rồi phía máy của trẻ."""

import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent import uninstall
from server import auth, devices, totp, two_factor
from server.models import AuditLog, Device, DeviceSecurityLog, Parent
from tests.conftest import PASSWORDS, bearer, text_of

A, B = "a@example.test", "b@example.test"
FINGERPRINT = "f" * 64  # máy của fixture device


def ask(client, email=A, password=None, **extra):
    body = {
        "email": email,
        "password": password or PASSWORDS[email],
        "fingerprint": FINGERPRINT,
        **extra,
    }
    return client.post("/api/v1/uninstall", json=body)


def recorded(db):
    db.expire_all()
    return [row.type for row in db.query(DeviceSecurityLog)]


# ---------- Server ----------


def test_right_password_records_event_and_revokes_device(client, db, child, device):
    assert ask(client).json() == {"approved": True}
    assert recorded(db) == ["uninstalled"]
    assert db.get(Device, device["device_id"]).revoked_at is not None
    assert client.get("/api/v1/policy", headers=bearer(device)).json()["error"] == "revoked"

    entry = db.query(AuditLog).filter_by(action="device.uninstall").one()
    assert (entry.child_id, entry.ip) == (child.id, "testclient")
    assert "bằng mật khẩu phụ huynh" in text_of(client.get(f"/children/{child.id}/audit"))
    assert "Đã gỡ cài đặt OpenGuard" in text_of(client.get(f"/children/{child.id}/report"))

    assert ask(client).status_code == 200  # máy gỡ dở, chạy lại lệnh
    assert recorded(db) == ["uninstalled"]


def test_wrong_password_changes_nothing_and_counts_as_failed_login(client, db, device):
    for _ in range(auth.MAX_FAILED_LOGINS):
        r = ask(client, password="sai-mat-khau-2026")
        assert (r.status_code, r.json()["error"]) == (401, "invalid_credentials")
    r = ask(client)
    assert (r.status_code, r.json()["error"]) == (423, "locked")
    assert recorded(db) == []
    assert db.get(Device, device["device_id"]).revoked_at is None


def test_other_parent_cannot_uninstall_this_device(client, db, device):
    r = ask(client, email=B)
    assert (r.status_code, r.json()["error"]) == (404, "not_found")
    assert recorded(db) == []


def test_two_factor_account_needs_the_code(client, db, device, monkeypatch):
    monkeypatch.setattr(totp, "current_step", lambda: 60_000_000)
    parent = db.query(Parent).filter_by(email=A).one()
    secret = totp.new_secret()
    parent.totp_secret = two_factor.seal_secret(parent, secret)
    db.commit()
    code = totp.code_at(secret, 60_000_000)

    assert ask(client).json()["error"] == "code_required"
    assert ask(client, code=f"{(int(code) + 1) % 10**6:06d}").json()["error"] == "invalid_code"
    assert recorded(db) == []
    assert ask(client, code=code).status_code == 200
    assert recorded(db) == ["uninstalled"]


def test_device_already_removed_on_dashboard_can_still_uninstall(client, db, device):
    row = db.get(Device, device["device_id"])
    devices.revoke_device(db, row, row.child.parent_id, None)
    removed_at = row.revoked_at
    assert ask(client).status_code == 200
    assert recorded(db) == ["uninstalled"]
    assert db.get(Device, device["device_id"]).revoked_at == removed_at


def test_uninstall_attempts_are_rate_limited(client, two_families):
    codes = {ask(client, email=f"la{i}@example.test", password="x").status_code for i in range(20)}
    assert codes == {401}
    assert ask(client).status_code == 429


# ---------- Máy của trẻ ----------


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """Máy giả: có thư mục cài, dữ liệu đã ghép, và ghi lại mọi lệnh hệ thống."""
    program, data = tmp_path / "Program Files" / "OpenGuardKids", tmp_path / "data"
    for folder in (program, data):
        folder.mkdir(parents=True)
        (folder / "tep.txt").write_text("x")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ProgramFiles", str(program.parent))
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    monkeypatch.setattr(uninstall, "FOLDER", program.resolve())
    monkeypatch.setattr(uninstall, "DATABASE", data / "agent.db")
    monkeypatch.setattr(uninstall, "CERTIFICATE", program / "server_tls.pem")
    monkeypatch.setattr(uninstall, "machine_fingerprint", lambda: FINGERPRINT)
    windll = SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: 1))
    monkeypatch.setattr(uninstall.ctypes, "windll", windll, raising=False)
    guard = Mock()
    guard.run_system_command.return_value.returncode = 0
    guard.disable_all_protections.return_value = {"dns": True}
    monkeypatch.setattr(uninstall, "dns_guard", guard)
    error = type("error", (Exception,), {})
    service = Mock(QueryServiceStatus=Mock(return_value=(0, 4)))
    monkeypatch.setitem(sys.modules, "pywintypes", SimpleNamespace(error=error))
    monkeypatch.setitem(sys.modules, "win32service", SimpleNamespace(SERVICE_STOPPED=1))
    monkeypatch.setitem(sys.modules, "win32serviceutil", service)
    store = uninstall.Store(data / "agent.db")
    store.put("server", "https://server.test")
    store.put("device", {"child_id": 1, "revoked": True})
    return SimpleNamespace(program=program, data=data, guard=guard, service=service, error=error)


def answers(monkeypatch, *typed, replies=()):
    typed, sent = iter(typed), []
    monkeypatch.setattr("builtins.input", lambda _: next(typed))
    monkeypatch.setattr(uninstall.getpass, "getpass", lambda _: "mat-khau")

    def ask_server(server, body):
        sent.append(json.loads(json.dumps(body)))
        reply = replies[len(sent) - 1]
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(uninstall, "ask_server", ask_server)
    return sent


def test_approved_uninstall_removes_everything(machine, monkeypatch, capsys):
    replies = [{"error": "code_required"}, {"approved": True}]
    sent = answers(monkeypatch, " a@example.test ", "123456", replies=replies)
    uninstall.main()
    assert [s.get("code") for s in sent] == [None, "123456"]
    assert sent[0]["email"] == "a@example.test"
    machine.service.StopService.assert_called_once_with("OpenGuardKids")
    machine.service.RemoveService.assert_called_once_with("OpenGuardKids")
    commands = [call.args[0][1:3] for call in machine.guard.run_system_command.call_args_list]
    assert commands == [["/End", "/TN"], ["/Delete", "/TN"], ["-NoProfile", "-Command"]]
    machine.guard.disable_all_protections.assert_called_once_with()
    assert not machine.program.exists() and not machine.data.exists()
    out = capsys.readouterr().out
    assert "Đã gỡ" in out and "tự xóa" not in out


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (
            {"error": "invalid_credentials", "detail": "Email hoặc mật khẩu không đúng"},
            "không đúng",
        ),
        (OSError("mất mạng"), "Không kết nối được server"),
        ({}, "Server từ chối"),
    ],
)
def test_nothing_is_removed_without_approval(machine, monkeypatch, reply, message):
    answers(monkeypatch, "a@example.test", replies=[reply])
    with pytest.raises(SystemExit, match=message):
        uninstall.main()
    machine.service.StopService.assert_not_called()
    machine.guard.disable_all_protections.assert_not_called()
    assert machine.program.exists() and machine.data.exists()


def test_service_that_does_not_stop_keeps_the_files(machine, monkeypatch):
    stuck = machine.error()
    stuck.winerror, stuck.strerror = 1053, "hết giờ chờ"
    machine.service.WaitForServiceStatus.side_effect = stuck
    answers(monkeypatch, "a@example.test", replies=[{"approved": True}])
    with pytest.raises(SystemExit, match="Chạy lại lệnh này"):
        uninstall.main()
    machine.service.RemoveService.assert_not_called()
    assert machine.program.exists() and machine.data.exists()


@pytest.mark.parametrize("failed", ["connected", "unplugged"])
def test_files_stay_until_dns_is_restored(machine, monkeypatch, failed):
    """Xóa thư mục khi DNS còn trỏ vào proxy thì máy mất mạng mà không còn lệnh nào để sửa."""
    if failed == "connected":
        machine.guard.disable_all_protections.return_value = {"dns": False}
    else:
        machine.guard.run_system_command.return_value.returncode = 1
    answers(monkeypatch, "a@example.test", replies=[{"approved": True}])
    with pytest.raises(SystemExit, match="DNS"):
        uninstall.main()
    assert machine.program.exists() and machine.data.exists()


def test_second_run_finishes_when_the_service_is_already_gone(machine, monkeypatch):
    gone = machine.error()
    gone.winerror, gone.strerror = 1060, "không có service"
    machine.service.QueryServiceStatus.side_effect = gone
    answers(monkeypatch, "a@example.test", replies=[{"approved": True}])
    uninstall.main()
    assert not machine.program.exists() and not machine.data.exists()


def test_unpaired_machine_does_not_need_a_password(machine, monkeypatch):
    uninstall.Store(uninstall.DATABASE).put("device", None)
    sent = answers(monkeypatch, "")
    uninstall.main()
    assert sent == [] and not machine.program.exists()


def test_refuses_to_run_from_another_folder_or_without_admin(machine, monkeypatch):
    monkeypatch.setattr(uninstall.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 0)
    with pytest.raises(SystemExit, match="quản trị"):
        uninstall.main()
    monkeypatch.setattr(uninstall, "FOLDER", machine.data)
    with pytest.raises(SystemExit, match="thư mục đã cài"):
        uninstall.main()
    assert machine.program.exists() and machine.data.exists()


def test_pinned_certificate_is_no_longer_trusted(machine):
    der = b"chung chi gia"
    uninstall.CERTIFICATE.write_text(uninstall.ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
    uninstall.forget_certificate()
    (command,), _ = machine.guard.run_system_command.call_args
    assert command[1:] == ["-delstore", "Root", uninstall.hashlib.sha1(der).hexdigest()]  # noqa: S324
