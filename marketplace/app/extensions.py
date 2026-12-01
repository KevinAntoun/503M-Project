import sqlite3

from flask import has_request_context, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import event
from sqlalchemy.engine import Engine

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address)


# --- SQLite concurrency settings --------------------------------------------
# WAL allows read requests to run while short write transactions reserve stock
# or finalize payment. Writers acquire their reservation before reading state.
@event.listens_for(Engine, "connect")
def _sqlite_on_connect(dbapi_connection, _record):
    if isinstance(dbapi_connection, sqlite3.Connection):
        dbapi_connection.isolation_level = None  # let SQLAlchemy emit BEGIN itself
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=3000")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()


@event.listens_for(Engine, "begin")
def _sqlite_on_begin(conn):
    if conn.dialect.name == "sqlite":
        read_only = conn.get_execution_options().get("mvm_read_only") or (
            has_request_context() and (
                request.method in {"GET", "HEAD", "OPTIONS"} or request.endpoint == "web.checkout_quote"
            )
        )
        conn.exec_driver_sql("BEGIN" if read_only else "BEGIN IMMEDIATE")
