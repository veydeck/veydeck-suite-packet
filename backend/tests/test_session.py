"""验证轮询读事务不会干扰正在写入的解析批次。"""

from pathlib import Path

from sqlalchemy import text

from app.db.session import create_database_engine


def test_reader_close_preserves_uncommitted_batch(tmp_path: Path) -> None:
    """在同一批两次写入之间打开并关闭查询，验证隔离性与最终行数。"""
    engine = create_database_engine(f"sqlite:///{tmp_path / 'test.db'}")
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE frames (id INTEGER PRIMARY KEY)"))
        with engine.begin() as writer:
            writer.execute(text("INSERT INTO frames VALUES (1)"))
            with engine.connect() as reader:
                assert reader.scalar(text("SELECT COUNT(*) FROM frames")) == 0
            writer.execute(text("INSERT INTO frames VALUES (2)"))
        with engine.connect() as reader:
            assert reader.scalars(text("SELECT id FROM frames ORDER BY id")).all() == [
                1,
                2,
            ]
    finally:
        engine.dispose()
