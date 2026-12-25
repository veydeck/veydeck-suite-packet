"""为后台解析和界面查询提供隔离的 SQLite 事务。"""

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, sessionmaker

from app.core.config import settings


def configure_sqlite_connection(dbapi_connection, _connection_record):
    """为每个物理连接启用 WAL、外键和等待超时。"""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    # 批量写入期间保留热点索引页，减少每次提交的随机回写。
    cursor.execute("PRAGMA cache_size=-16384")
    cursor.execute("PRAGMA wal_autocheckpoint=8192")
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


def init_db(database: Engine = engine):
    """原子替换旧摘要表，保留原始文件注册信息，由工作线程重建索引。"""
    with database.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        schema = inspect(connection)
        rebuild = schema.has_table("pcap_files") and "storage_id" not in {
            column["name"] for column in schema.get_columns("pcap_files")
        }
        if rebuild:
            # 先保存全部注册信息。任何一步失败都会回滚，文件本身从不移动。
            connection.exec_driver_sql(
                "CREATE TEMP TABLE rebuild_files AS SELECT id, filename, original_filename, file_path, file_size, created_at, updated_at FROM pcap_files"
            )
            connection.exec_driver_sql("DROP TABLE IF EXISTS packet_summaries")
            connection.exec_driver_sql("DROP TABLE pcap_files")
        from app.models.models import source_index

        if not rebuild and schema.has_table("pcap_files"):
            existing = {col["name"] for col in schema.get_columns("pcap_files")}
            for name in (
                "source_type",
                "source_suite_id",
                "source_instance_id",
                "source_artifact_id",
            ):
                if name not in existing:
                    connection.exec_driver_sql(
                        f"ALTER TABLE pcap_files ADD COLUMN {name} TEXT"
                    )
        Base.metadata.create_all(bind=connection)
        source_index.create(connection, checkfirst=True)
        if rebuild:
            connection.exec_driver_sql("""
                INSERT INTO pcap_files (id,filename,original_filename,file_path,file_size,created_at,updated_at,status,packet_count,parsed_bytes)
                SELECT id,filename,original_filename,file_path,file_size,created_at,updated_at,'queued',0,0 FROM rebuild_files
            """)
            connection.exec_driver_sql("DROP TABLE rebuild_files")
        connection.commit()
