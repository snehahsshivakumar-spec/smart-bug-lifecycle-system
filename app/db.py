
"""
Database access layer.

Runs on SQLite by default so the app works with zero setup.
Supports MySQL for deployment using SBL_DB_URI.
"""

import sqlite3
import os
import ssl
from urllib.parse import urlparse, unquote
from flask import g

DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "sbl_system.db"
)

SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'Tester',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS project_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    project_role TEXT,
    UNIQUE (project_id, user_id),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS bugs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    reproduction_steps TEXT,
    severity TEXT DEFAULT 'Medium',
    priority TEXT DEFAULT 'Medium',
    status TEXT DEFAULT 'New',
    reported_by INTEGER,
    assigned_to INTEGER,
    assigned_tester INTEGER,
    reopen_count INTEGER DEFAULT 0,
    attachment_path TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (reported_by) REFERENCES users(id),
    FOREIGN KEY (assigned_to) REFERENCES users(id),
    FOREIGN KEY (assigned_tester) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS bug_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bug_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    comment TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS bug_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bug_id INTEGER NOT NULL,
    user_id INTEGER,
    action TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS root_cause_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bug_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    preventive_action TEXT,
    technical_recommendation TEXT,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS knowledge_base (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bug_id INTEGER,
    title TEXT NOT NULL,
    problem_summary TEXT,
    solution TEXT NOT NULL,
    tags TEXT,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE SET NULL,
    FOREIGN KEY (created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    version_number TEXT NOT NULL,
    release_type TEXT DEFAULT 'Minor',
    release_notes TEXT,
    status TEXT DEFAULT 'Planned',
    released_at TIMESTAMP NULL,
    created_by INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS release_bugs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    release_id INTEGER NOT NULL,
    bug_id INTEGER NOT NULL,
    UNIQUE (release_id, bug_id),
    FOREIGN KEY (release_id) REFERENCES releases(id) ON DELETE CASCADE,
    FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    release_id INTEGER NOT NULL,
    environment TEXT DEFAULT 'Staging',
    deployed_by INTEGER,
    verification_token TEXT UNIQUE,
    verified INTEGER DEFAULT 0,
    verification_notes TEXT,
    deployed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (release_id) REFERENCES releases(id) ON DELETE CASCADE,
    FOREIGN KEY (deployed_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    message TEXT NOT NULL,
    link TEXT,
    is_read INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
"""


class MySQLConnection:
    """Adapter that lets existing Flask code use ? placeholders."""

    def __init__(self, connection):
        self.connection = connection

    def execute(self, sql, params=()):
        cursor = self.connection.cursor()
        cursor.execute(sql.replace("?", "%s"), params)
        return cursor

    def commit(self):
        self.connection.commit()

    def close(self):
        self.connection.close()


def _connect_mysql(uri):
    try:
        import pymysql
    except ImportError as exc:
        raise RuntimeError(
            "MySQL mode requires PyMySQL. "
            "Run: python -m pip install PyMySQL"
        ) from exc

    parsed = urlparse(
        uri.replace("mysql+pymysql://", "mysql://", 1)
    )

    database = parsed.path.lstrip("/")

    if not database:
        raise RuntimeError(
            "SBL_DB_URI must include the database name."
        )

    # Create TLS context for Enzonic MySQL.
    ssl_context = ssl.create_default_context()

    conn = pymysql.connect(
        host=parsed.hostname or "localhost",
        port=parsed.port or 3306,
        user=unquote(parsed.username or ""),
        password=unquote(parsed.password or ""),
        database=database,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
        ssl=ssl_context,
        connect_timeout=30,
        read_timeout=30,
        write_timeout=30
    )

    return MySQLConnection(conn)


def get_db():
    if "db" not in g:
        uri = os.environ.get("SBL_DB_URI", "").strip()

        if uri.startswith(("mysql://", "mysql+pymysql://")):
            g.db = _connect_mysql(uri)
        else:
            g.db = sqlite3.connect(
                DB_PATH,
                detect_types=sqlite3.PARSE_DECLTYPES
            )
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(e=None):
    db = g.pop("db", None)

    if db is not None:
        db.close()


def init_db():
    uri = os.environ.get("SBL_DB_URI", "").strip()

    if uri.startswith(("mysql://", "mysql+pymysql://")):
        # MySQL schema must already be installed.
        return

    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA_SQLITE)
    db.commit()

    # Upgrade older SQLite databases.
    cols = [
        r[1]
        for r in db.execute(
            "PRAGMA table_info(bugs)"
        ).fetchall()
    ]

    if "assigned_tester" not in cols:
        db.execute(
            "ALTER TABLE bugs ADD COLUMN assigned_tester "
            "INTEGER REFERENCES users(id)"
        )

    if "reopen_count" not in cols:
        db.execute(
            "ALTER TABLE bugs ADD COLUMN reopen_count "
            "INTEGER DEFAULT 0"
        )

    db.commit()
    db.close()


def init_app(app):
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()
