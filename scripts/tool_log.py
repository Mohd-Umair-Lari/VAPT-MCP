from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ToolRunLog:
    def __init__(self, report_dir: str | Path, assessment_id: str, mode: str):
        self.assessment_id = assessment_id
        self.mode = mode
        self.path = Path(report_dir) / "logs" / f"{assessment_id}.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("", encoding="utf-8")

    def record(self, tool: str, status: str, **details: Any) -> None:
        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "assessment_id": self.assessment_id,
            "mode": self.mode,
            "tool": tool,
            "status": status,
        }
        if details:
            entry["details"] = details
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
