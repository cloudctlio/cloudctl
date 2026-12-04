"""What a claim check may read from a cloud. One reader per cloud; every
method returns None when it cannot answer (no access, nothing matched), so a
claim it cannot reach is reported as not checkable rather than guessed."""

from __future__ import annotations

from typing import Protocol


class Reader(Protocol):
    cloud: str
    fetched: dict      # key -> data, every read this reader made (merged into the report's sources)

    def workloads(self, hint: str) -> list[dict] | None:
        """Long-running compute whose name contains `hint`, each as
        {"id", "kind", "running", "desired", "stopped": [{"at", "reason"}],
         "events": [str]}. `stopped` lists recent stops, newest first."""

    def search_logs(self, hint: str, pattern: str, minutes: int) -> list[dict] | None:
        """Log lines matching `pattern` in logs whose name contains `hint`,
        over the last `minutes`, each as {"time", "message"}."""
