from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from guardwaf_gateway.config import settings
from guardwaf_gateway.db.orm_models import Base

db_url = settings.get_normalized_database_url()
connect_args = {}
if db_url.startswith("sqlite"):
    connect_args = {"check_same_thread": False, "timeout": 30.0}

engine = create_engine(db_url, connect_args=connect_args, pool_pre_ping=True)

if db_url.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _configure_sqlite_pragmas(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA busy_timeout=30000")
            if ":memory:" not in db_url:
                cursor.execute("PRAGMA journal_mode=WAL")
        finally:
            cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    Base.metadata.create_all(bind=engine)
    ts_col_type = "TIMESTAMP" if engine.dialect.name == "postgresql" else "DATETIME"
    # Ensure latency_ms & tamper-evident hash chain columns exist for SQLite/existing tables
    for col_def in [
        ("latency_ms", "FLOAT DEFAULT 0.0"),
        ("prev_hash", "VARCHAR(64)"),
        ("entry_hash", "VARCHAR(64)"),
    ]:
        try:
            with engine.connect() as conn:
                conn.execute(text(f"ALTER TABLE audit_logs ADD COLUMN {col_def[0]} {col_def[1]}"))
                conn.commit()
        except Exception:
            pass  # Column already exists

    # Ensure HITL score, raw parameter digest, and approval/execution columns exist
    for col_def in [
        ("fraud_score", "FLOAT DEFAULT 0.0"),
        ("confidence_score", "FLOAT DEFAULT 0.0"),
        ("risk_level", "VARCHAR(50) DEFAULT 'MEDIUM'"),
        ("risk_reasons", "TEXT"),
        ("parameter_digest", "VARCHAR(64)"),
        ("approval_token", "TEXT"),
        ("approved_by", "VARCHAR(100)"),
        ("approved_at", ts_col_type),
        ("execution_started_at", ts_col_type),
        ("executed_at", ts_col_type),
    ]:
        try:
            with engine.connect() as conn:
                conn.execute(text(f"ALTER TABLE hitl_queue ADD COLUMN {col_def[0]} {col_def[1]}"))
                conn.commit()
        except Exception:
            pass  # Column already exists


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
