from pathlib import Path
import sqlite3


class BankingDB:
    def __init__(self, db_path: str = "banking.db") -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        if Path(self.db_path).exists():
            return

        rows = [
            (1, "Aarav Sharma", "SBIN0001234", "123456789012", "ABCDE1234F", 85000.0, "Delhi"),
            (2, "Isha Verma", "HDFC0004321", "223456789012", "PQRSX4321K", 120000.0, "Mumbai"),
            (3, "Kabir Nair", "ICIC0009876", "323456789012", "LMNOP6789Q", 44000.0, "Bengaluru"),
            (4, "Neha Joshi", "AXIS0007654", "423456789012", "ZXCVB1234N", 64000.0, "Pune"),
            (5, "Rohan Gupta", "YESB0000123", "523456789012", "QWERT5678M", 91000.0, "Noida"),
            (6, "Meera Iyer", "KKBK0001111", "623456789012", "ASDFG2468P", 73000.0, "Chennai"),
            (7, "Anaya Singh", "UBIN0005555", "723456789012", "HJKLO1357R", 58000.0, "Lucknow"),
            (8, "Vihaan Rao", "BARB0002468", "823456789012", "TYUIO9753S", 150000.0, "Hyderabad"),
            (9, "Siya Patel", "PUNB0008080", "923456789012", "BNMZX8642T", 67000.0, "Ahmedabad"),
            (10, "Arjun Das", "IDIB0002020", "103456789012", "CVBNM1122Y", 39000.0, "Kolkata"),
        ]

        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE customers (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    ifsc TEXT NOT NULL,
                    account_no TEXT NOT NULL,
                    pan TEXT NOT NULL,
                    balance REAL NOT NULL,
                    city TEXT NOT NULL
                )
                """
            )
            conn.executemany(
                "INSERT INTO customers (id, name, ifsc, account_no, pan, balance, city) VALUES (?, ?, ?, ?, ?, ?, ?)",
                rows,
            )

    def execute_query(self, sql: str) -> list[dict]:
        clean = sql.strip().rstrip(";")
        lowered = clean.lower()
        if not lowered.startswith("select"):
            raise ValueError("Only SELECT queries are allowed")
        forbidden = ["insert", "update", "delete", "drop", "alter", "truncate", "create", "replace", "attach"]
        if any(token in lowered for token in forbidden):
            raise ValueError("Mutating statements are blocked")

        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(clean).fetchall()
            return [dict(row) for row in rows]
