import sqlite3
from pathlib import Path
from datetime import datetime
from contextlib import closing

DB_PATH = Path(__file__).resolve().parent / "data" / "ssh_guard.db"

def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn

def init_database():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(get_connection()) as conn, conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL, source_ip TEXT, username TEXT,
            attempts INTEGER DEFAULT 0, message TEXT, action TEXT DEFAULT 'None'
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS blocked_ips (
            ip TEXT PRIMARY KEY, blocked_at TEXT NOT NULL, reason TEXT,
            active INTEGER DEFAULT 1, unblocked_at TEXT
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip)")
    print("SSH Guard database initialized.")

def add_event(event_type, source_ip=None, username=None, attempts=0, message="", action="None"):
    with closing(get_connection()) as conn, conn:
        conn.execute("""INSERT INTO events
            (timestamp,event_type,source_ip,username,attempts,message,action)
            VALUES (?,?,?,?,?,?,?)""",
            (datetime.now().isoformat(timespec="seconds"), event_type, source_ip,
             username, attempts, message, action))

if __name__ == "__main__":
    init_database()
