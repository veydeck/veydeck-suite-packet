"""为后台解析和界面查询提供隔离的 SQLite 事务。"""

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.engine import Engine
from app.core.config import settings


def configure_sqlite_connection(dbapi_connection, _connection_record):
    """为每个物理连接启用 WAL、外键和等待超时。"""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA busy_timeout=30000")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def create_database_engine(url: str) -> Engine:
    """文件库使用默认连接池，防止读会话关闭时回滚另一个会话的写入。"""
    database = create_engine(
        url, connect_args={"check_same_thread": False, "timeout": 30}
    )
    event.listen(database, "connect", configure_sqlite_connection)
    return database


engine = create_database_engine(settings.DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """请求结束后归还连接，未提交事务由本会话回滚。"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """初始化表和索引，再补全已有数据库的列。"""
    Base.metadata.create_all(bind=engine)
    _upgrade_schema()


def _upgrade_schema():
    """为旧表补齐异常标记字段。"""
    inspector = inspect(engine)
    if "packet_summaries" not in inspector.get_table_names():
        return

    columns = {column["name"] for column in inspector.get_columns("packet_summaries")}
    if "anomalies" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE packet_summaries ADD COLUMN anomalies VARCHAR")
            )
