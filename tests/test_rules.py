import html
import re

import pytest

from server import policy_form
from server.crud import latest_policy
from tests.conftest import assert_private, text_of


def rules_form(page, **changes):
    """Đọc form đúng như trình duyệt gửi lên, rồi sửa vài trường."""
    form = {}
    for tag in re.findall(r"<input[^>]*>", page):
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        if "name" not in attrs or (attrs.get("type") == "checkbox" and " checked" not in tag):
            continue
        form.setdefault(attrs["name"], []).append(html.unescape(attrs.get("value", "")))
    for name, value in re.findall(r'<textarea[^>]*name="(\w+)"[^>]*>(.*?)</textarea>', page, re.S):
        form[name] = [html.unescape(value)]
    for options in re.findall(r'<select name="app_action">(.*?)</select>', page, re.S):
        form.setdefault("app_action", []).append(
            "allow" if 'value="allow" selected' in options else "block"
        )
    return form | changes


def post_rules(client, child, **changes):
    page = client.get(f"/children/{child.id}/rules").text
    return client.post(
        f"/children/{child.id}/rules", data=rules_form(page, **changes), follow_redirects=False
    )


def test_unchanged_form_round_trips_without_new_version(client, db, child):
    assert "không có gì thay đổi" in text_of(post_rules(client, child))
    assert latest_policy(db, child.id).version == 1


def test_rules_form_saves_every_part(client, db, child):
    sha = "ab" * 32
    r = post_rules(
        client,
        child,
        quota_weekday_min="60",
        idle_min="3",
        day0=["16", "17"],
        day6=[],
        app_name=["Game.exe", "roblox", ""],
        app_label=["Trò chơi X", "", ""],
        app_sha256=[sha.upper(), "", ""],
        blocked_categories=["game", "adult"],
        blocked_domains="https://www.example.com/abc?x=1\nexample.net, Example.net",
        allowed_domains="trường.vn",
    )
    assert r.status_code == 303, r.text
    policy = latest_policy(db, child.id)
    time, web = policy.body["time"], policy.body["web"]
    assert policy.version == 2
    assert (time["quota_weekday_min"], time["idle_limit_sec"]) == (60, 180)
    assert time["warn_before_min"] == [10, 5, 1]
    assert time["schedule"][0] == "0" * 16 + "11" + "0" * 30
    assert time["schedule"][6] == "0" * 48
    assert policy.body["apps"]["rules"] == [
        {"name": "game.exe", "sha256": sha, "action": "block", "label": "Trò chơi X"},
        {"name": "roblox.exe", "sha256": None, "action": "block", "label": "roblox.exe"},
    ]
    assert web["blocked_domains"] == ["example.com", "example.net"]
    assert web["allowed_domains"] == ["xn--trng-rib8295b.vn"]
    assert web["blocked_categories"] == ["game", "adult"]
    assert "phiên bản 2" in text_of(client.get(r.headers["location"]))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"quota_weekday_min": "1441"}, "Hạn mức ngày thường"),
        ({"quota_weekend_min": "-5"}, "Hạn mức cuối tuần"),
        ({"app_name": ["C:\\game.exe"]}, "Tên ứng dụng không hợp lệ"),
        ({"app_name": ["game.exe"], "app_sha256": ["abc"]}, "SHA-256"),
        ({"blocked_domains": "khong hop le!"}, "Tên miền không hợp lệ"),
        ({"blocked_domains": "a.com", "allowed_domains": "a.com"}, "Vừa chặn vừa cho phép"),
    ],
)
def test_invalid_rules_are_refused_and_input_is_kept(client, db, child, changes, message):
    r = post_rules(client, child, **changes)
    assert r.status_code == 422
    page = html.unescape(r.text)
    assert message in page
    for value in changes.values():
        assert (value if isinstance(value, str) else value[0]) in page
    assert latest_policy(db, child.id).version == 1


def test_rules_page_is_private(client, db, child):
    url = f"/children/{child.id}/rules"
    assert_private(client, reads=[url], writes=[url])
    assert latest_policy(db, child.id).version == 1


def test_day_ranges():
    assert policy_form.day_ranges("0" * 48) == "khóa cả ngày"
    assert policy_form.day_ranges("1" * 48) == "00:00–24:00"
    assert policy_form.day_ranges("0" * 15 + "11" + "0" * 30 + "1") == "07:30–08:30, 23:30–24:00"


def test_allow_survives_edit_and_is_shown_in_audit(client, db, child):
    from server.audit_view import policy_changes

    old = latest_policy(db, child.id).body
    response = post_rules(
        client, child, app_action=["allow"], app_name=["school.exe"], app_sha256=["ab" * 32]
    )
    assert response.status_code == 303
    current = latest_policy(db, child.id).body
    assert current["apps"]["rules"][0]["action"] == "allow"
    assert "Ứng dụng được phép: thêm school.exe" in policy_changes(old, current)
    assert "không có gì thay đổi" in text_of(post_rules(client, child))


def test_unknown_app_action_rejected(client, child):
    assert post_rules(client, child, app_action=["other"], app_name=["x.exe"]).status_code == 422


def test_allow_requires_hash(client, child):
    response = post_rules(client, child, app_action=["allow"], app_name=["school.exe"])
    assert response.status_code == 422
    assert "Cần mã SHA-256 để cho phép school.exe" in response.text
