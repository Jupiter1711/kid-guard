import sqlite3

import pytest
from sqlalchemy import inspect

from server import db as database
from server.db import Base, init_db, make_engine

FIRST = database.MIGRATIONS / "0001_init.sql"


def new_engine(path):
    return make_engine(f"sqlite:///{path.as_posix()}")


def version(engine):
    with engine.connect() as connection:
        return connection.exec_driver_sql("PRAGMA user_version").scalar()


def schema(engine):
    found = inspect(engine)
    return {
        table: {
            "columns": {
                c["name"]: (str(c["type"]), c["nullable"]) for c in found.get_columns(table)
            },
            "primary_key": found.get_pk_constraint(table)["constrained_columns"],
            "indexes": sorted((i["name"], i["column_names"]) for i in found.get_indexes(table)),
            "unique": sorted(u["column_names"] for u in found.get_unique_constraints(table)),
            "foreign_keys": sorted(
                (f["constrained_columns"], f["referred_table"], f["options"].get("ondelete"))
                for f in found.get_foreign_keys(table)
            ),
        }
        for table in found.get_table_names()
    }


def test_migrations_build_the_same_schema_as_models(tmp_path):
    migrated, expected = new_engine(tmp_path / "a.db"), new_engine(tmp_path / "b.db")
    init_db(migrated)
    Base.metadata.create_all(expected)
    assert schema(migrated) == schema(expected)


def test_old_database_is_upgraded_and_keeps_its_data(tmp_path):
    engine = new_engine(tmp_path / "old.db")
    statements = FIRST.read_text(encoding="utf-8").split(";")
    with engine.begin() as connection:
        for sql in statements[:2]:
            connection.exec_driver_sql(sql)
        connection.exec_driver_sql(
            "INSERT INTO parents VALUES (1, 'a@x.test', 'x', 'parent', 0, NULL, NULL, '2026-12-05')"
        )
    assert set(schema(engine)) == {"parents", "children"}

    for _ in range(2):
        init_db(engine)
    assert set(schema(engine)) == set(Base.metadata.tables)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT email FROM parents").scalar() == "a@x.test"


def test_failed_migration_changes_nothing(tmp_path, monkeypatch):
    engine = new_engine(tmp_path / "t.db")
    (tmp_path / "0001_a.sql").write_text("CREATE TABLE a (id INTEGER);", encoding="utf-8")
    monkeypatch.setattr(database, "MIGRATIONS", tmp_path)
    init_db(engine)
    (tmp_path / "0002_b.sql").write_text(
        "CREATE TABLE b (id INTEGER); ALTER TABLE a DROP COLUMN khong_co;", encoding="utf-8"
    )
    with pytest.raises(sqlite3.OperationalError):
        init_db(engine)
    assert set(schema(engine)) == {"a"} and version(engine) == 1

    (tmp_path / "0002_b.sql").write_text("CREATE TABLE b (id INTEGER);", encoding="utf-8")
    init_db(engine)
    assert set(schema(engine)) == {"a", "b"} and version(engine) == 2


def test_database_newer_than_code_is_refused(tmp_path):
    engine = new_engine(tmp_path / "t.db")
    init_db(engine)
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA user_version = 9999")
    with pytest.raises(RuntimeError, match="mới hơn code"):
        init_db(engine)
