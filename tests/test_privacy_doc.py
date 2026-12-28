"""PRIVACY.md phải giải thích đúng những cột server đang lưu, không thiếu và không thừa."""

import re
from pathlib import Path

import pytest

from server.db import Base

DOC = (Path(__file__).parent.parent / "docs" / "PRIVACY.md").read_text(encoding="utf-8")
SECTIONS = dict(re.findall(r"^#### `(\w+)`\n(.*?)(?=^#|\Z)", DOC, re.S | re.M))
ROW = re.compile(r"^\| `(\w+)` \| (.+?) \| (.+?) \| (.+?) \|$", re.M)


def test_every_table_has_a_section():
    assert set(SECTIONS) == set(Base.metadata.tables)


@pytest.mark.parametrize("table", sorted(Base.metadata.tables))
def test_every_column_has_purpose_retention_and_viewers(table):
    documented = [name for name, *_ in ROW.findall(SECTIONS[table])]
    assert sorted(documented) == sorted(Base.metadata.tables[table].columns.keys())
