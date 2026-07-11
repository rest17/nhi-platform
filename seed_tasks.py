"""Seed nhi.db with demo tasks.

Each run inserts seed tasks whose title isn't already in the table (top-up,
never duplicates). --fresh additionally resets any seed task that is 'done'
back to 'open', leaving user-created tasks untouched.
"""

import argparse
import secrets
import sqlite3
import time

from app import DB_PATH, init_db

SEED_TITLES = [
    "Summarize today's signups",
    "Fetch https://example.com and store a one-line summary",
    "Rotate the staging credentials",
    "Audit agent token_count for anomalous usage",
    "Verify JWKS endpoint returns a valid P-256 key",
    "Prune expired sessions from the database",
    "Send weekly digest to registered users",
    "Check staging environment health and report status",
]


def seed(fresh: bool = False) -> tuple[int, int, int]:
    """Return (inserted, reopened, skipped)."""
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        existing = {
            row["title"]: row["status"]
            for row in conn.execute("SELECT title, status FROM tasks").fetchall()
        }
        now = int(time.time())
        inserted = reopened = skipped = 0
        for title in SEED_TITLES:
            if title not in existing:
                conn.execute(
                    "INSERT INTO tasks (id, title, payload, status, created_at) "
                    "VALUES (?, ?, '{}', 'open', ?)",
                    ("task_" + secrets.token_hex(8), title, now),
                )
                inserted += 1
            elif fresh and existing[title] == "done":
                conn.execute(
                    "UPDATE tasks SET status='open', completed_by=NULL, "
                    "completed_at=NULL WHERE title=?",
                    (title,),
                )
                reopened += 1
            else:
                skipped += 1
    return inserted, reopened, skipped


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed demo tasks into nhi.db")
    parser.add_argument("--fresh", action="store_true",
                        help="reopen completed seed tasks (never touches user tasks)")
    args = parser.parse_args()
    ins, re, sk = seed(fresh=args.fresh)
    print(f"{ins} inserted, {re} reopened, {sk} skipped")
