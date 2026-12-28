import sys

import pytest

from server import crypto


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI chỉ có trên Windows")
def test_dpapi_key_is_created_once_and_not_stored_in_clear(tmp_path, monkeypatch):
    monkeypatch.delenv("OGK_DATA_KEY")
    monkeypatch.setattr(crypto, "KEY_FILE", tmp_path / "data_key.dpapi")
    crypto._load_key.cache_clear()
    key = crypto.data_key()
    sealed = crypto.encrypt("xin chào", "a")
    crypto._load_key.cache_clear()
    assert crypto.data_key() == key
    assert crypto.decrypt(sealed, "a") == "xin chào"
    assert key not in crypto.KEY_FILE.read_bytes()


def test_bad_key_is_reported(monkeypatch):
    for value in ("không phải base64", "bmdhbg=="):
        monkeypatch.setenv("OGK_DATA_KEY", value)
        crypto._load_key.cache_clear()
        with pytest.raises(crypto.DataKeyError):
            crypto.data_key()
