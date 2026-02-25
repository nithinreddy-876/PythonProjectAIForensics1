from datetime import datetime, timezone
from db import get_conn

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def log_custody(case_id: int, action: str, actor: str, evidence_id=None, details=None):
    conn = get_conn()
    conn.execute(
        "INSERT INTO custody(case_id, evidence_id, action, actor, timestamp, details) VALUES (?,?,?,?,?,?)",
        (case_id, evidence_id, action, actor, now_iso(), details)
    )
    conn.commit()
    conn.close()
