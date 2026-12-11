import os
from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from . import config

if config.DATABASE_URL.startswith("sqlite"):
    os.makedirs("data", exist_ok=True)
engine = create_engine(config.DATABASE_URL, pool_pre_ping=True,
                       connect_args={"check_same_thread": False, "timeout": 30} if config.DATABASE_URL.startswith("sqlite") else {})
if config.DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _pragma(conn, _):
        conn.isolation_level = None  # we send BEGIN ourselves (below)
        conn.execute("PRAGMA journal_mode=WAL")

    @event.listens_for(engine, "begin")
    def _begin(conn):
        # Demo database only: take the write lock when the transaction starts. With the default deferred BEGIN, two requests that
        # both read first and write later fail at once with "database is locked" (a stale snapshot cannot be upgraded).
        conn.exec_driver_sql("BEGIN IMMEDIATE")
SessionLocal = sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    with SessionLocal() as db:
        yield db
