
import sqlite3
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "scamshield.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_type TEXT NOT NULL,
                scanned_input TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                risk_score REAL NOT NULL,
                scan_date TEXT NOT NULL
            )
        """)


def save_scan(input_type, content, result):

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO scan_history
            (input_type, scanned_input, risk_level,
             risk_score, scan_date)
            VALUES (?, ?, ?, ?, ?)
        """, (
            input_type,
            content,
            result["risk_level"],
            result["risk_score"],
            datetime.now().strftime("%d-%m-%Y %I:%M:%S %p")
        ))


def get_history():

    with get_connection() as connection:

        records = connection.execute("""
            SELECT * FROM scan_history
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        return [dict(record) for record in records]


def get_statistics():

    with get_connection() as connection:

        total = connection.execute(
            "SELECT COUNT(*) FROM scan_history"
        ).fetchone()[0]

        safe = connection.execute(
            "SELECT COUNT(*) FROM scan_history WHERE risk_level = 'Safe'"
        ).fetchone()[0]

        suspicious = connection.execute(
            "SELECT COUNT(*) FROM scan_history WHERE risk_level = 'Suspicious'"
        ).fetchone()[0]

        high_risk = connection.execute(
            "SELECT COUNT(*) FROM scan_history WHERE risk_level = 'High Risk'"
        ).fetchone()[0]

        messages = connection.execute(
            "SELECT COUNT(*) FROM scan_history WHERE input_type = 'message'"
        ).fetchone()[0]

        urls = connection.execute(
            "SELECT COUNT(*) FROM scan_history WHERE input_type = 'url'"
        ).fetchone()[0]

        return {
            "total": total,
            "safe": safe,
            "suspicious": suspicious,
            "high_risk": high_risk,
            "messages": messages,
            "urls": urls
        }
