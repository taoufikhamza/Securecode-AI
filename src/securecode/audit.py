"""
JSONL audit logger for full traceability of SecureCode AI decisions.
Required by the EMSI specification: 'Les résultats et les décisions doivent être tracés (logs, journal d'audit)'.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_AUDIT_LOG = Path(__file__).resolve().parent.parent.parent / "logs" / "audit_log.jsonl"


def log_audit_event(
    event_type: str,
    payload: Dict[str, Any],
    log_path: Path = DEFAULT_AUDIT_LOG,
) -> Dict[str, Any]:
    """Append one structured JSON event to the audit log."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        **payload,
    }
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def read_audit_log(
    limit: int = 100,
    log_path: Path = DEFAULT_AUDIT_LOG,
) -> List[Dict[str, Any]]:
    """Return the most recent audit log events (newest first)."""
    if not log_path.exists():
        return []
    records: List[Dict[str, Any]] = []
    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return list(reversed(records[-limit:]))
