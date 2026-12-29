# Stan aplikacji w SQLite: przetworzone UID, decyzje, oznaczenia i metadane.

import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS folders (account TEXT, folder TEXT, uidvalidity INTEGER, last_uid INTEGER,
                                    PRIMARY KEY (account, folder));
CREATE TABLE IF NOT EXISTS messages (account TEXT, message_id TEXT, ts REAL, decision TEXT, score REAL,
                                     model_score REAL, reasons TEXT, action TEXT, subject TEXT, sender TEXT,
                                     feedback TEXT DEFAULT '', PRIMARY KEY (account, message_id));
CREATE TABLE IF NOT EXISTS feedback (account TEXT, message_id TEXT, ts REAL, label TEXT, kind TEXT,
                                     model_decision TEXT);
CREATE TABLE IF NOT EXISTS meta (account TEXT, key TEXT, value TEXT, PRIMARY KEY (account, key));
"""


class State:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30)
        self.db.executescript(SCHEMA)

    def folder(self, account, folder):
        r = self.db.execute("SELECT uidvalidity, last_uid FROM folders WHERE account=? AND folder=?",
                            (account, folder)).fetchone()
        return r if r else (None, None)

    def set_folder(self, account, folder, uidvalidity, last_uid):
        self.db.execute("INSERT OR REPLACE INTO folders VALUES (?,?,?,?)", (account, folder, uidvalidity, last_uid))
        self.db.commit()

    def record(self, account, message_id, decision, score, model_score, reasons, action, subject, sender):
        self.db.execute("INSERT OR REPLACE INTO messages (account, message_id, ts, decision, score, model_score, "
                        "reasons, action, subject, sender) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (account, message_id, time.time(), decision, score, model_score, "; ".join(reasons),
                         action, subject[:200], sender[:200]))
        self.db.commit()

    def message(self, account, message_id):
        r = self.db.execute("SELECT decision, action, feedback, sender, ts FROM messages WHERE account=? AND message_id=?",
                            (account, message_id)).fetchone()
        return dict(zip(("decision", "action", "feedback", "sender", "ts"), r)) if r else None

    def decision_of(self, account, message_id):
        r = self.db.execute("SELECT decision FROM messages WHERE account=? AND message_id=?",
                            (account, message_id)).fetchone()
        return r[0] if r else ""

    def moved_to_spam_recently(self, account, days=30):
        since = time.time() - days * 86400
        return [r[0] for r in self.db.execute(
            "SELECT message_id FROM messages WHERE account=? AND action='spam' AND feedback='' AND ts>?",
            (account, since))]

    def add_feedback(self, account, message_id, label, kind, model_decision, sender="", subject=""):
        # Mail spoza bazy też jest zapisywany, żeby nie został oceniony ponownie.
        now = time.time()
        action = "user-safe" if label == "ham" else "user-report"
        self.db.execute("INSERT INTO feedback VALUES (?,?,?,?,?,?)",
                        (account, message_id, now, label, kind, model_decision))
        cur = self.db.execute("UPDATE messages SET feedback=?, action=? WHERE account=? AND message_id=?",
                              (label, action, account, message_id))
        if not cur.rowcount:
            self.db.execute("INSERT INTO messages (account, message_id, ts, decision, score, model_score, reasons, "
                            "action, subject, sender, feedback) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (account, message_id, now, "ok" if label == "ham" else "spam", None, None,
                             "oznaczenie użytkownika", action, subject[:200], sender[:200], label))
        self.db.commit()

    def feedback_since(self, account, ts):
        return self.db.execute("SELECT COUNT(*) FROM feedback WHERE account=? AND ts>?", (account, ts)).fetchone()[0]

    def get(self, account, key, default=None):
        r = self.db.execute("SELECT value FROM meta WHERE account=? AND key=?", (account, key)).fetchone()
        return r[0] if r else default

    def set(self, account, key, value):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?,?)", (account, key, str(value)))
        self.db.commit()

    def unset(self, account, key):
        self.db.execute("DELETE FROM meta WHERE account=? AND key=?", (account, key))
        self.db.commit()

    def last_activity(self, account) -> float:
        # Czas ostatniego cyklu (albo ostatniej decyzji w starszych bazach).
        cyc = float(self.get(account, "last_cycle_ts", 0) or 0)
        r = self.db.execute("SELECT MAX(ts) FROM messages WHERE account=?", (account,)).fetchone()
        return max(cyc, float(r[0] or 0))

    def summary(self, account):
        dec = dict(self.db.execute("SELECT decision, COUNT(*) FROM messages WHERE account=? "
                                   "AND score IS NOT NULL GROUP BY decision",  # bez wierszy dopisanych z samych oznaczeń
                                   (account,)).fetchall())
        fb = dict(self.db.execute("SELECT kind, COUNT(*) FROM feedback WHERE account=? GROUP BY kind",
                                  (account,)).fetchall())
        return dec, fb
