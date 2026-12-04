"""One clock for everything cctl shows the model: UTC, written as
2026-12-03T19:14:39Z.

botocore turns the epoch timestamps most AWS APIs return (CloudTrail
EventTime, CloudWatch datapoints, ECS stoppedAt, ...) into datetimes in the
machine's LOCAL time zone. cctl then wrote them with a literal "Z", so on a
laptop in UTC-6 a CloudTrail change at 19:14:39 UTC reached the model as
"13:14:39Z", six hours before the log lines (which were UTC) that it caused.
The model had to reconcile two clocks, the timing it reported could not be
found in the fetched data, and the grounding checks then marked correct
claims as untraceable. Nothing about this is specific to a service or a
fault: it only shows up when the machine is not on UTC.
"""

from __future__ import annotations

from datetime import datetime, timezone

UTC_FMT = "%Y-%m-%dT%H:%M:%SZ"


def to_utc(value: datetime) -> datetime:
    """An aware datetime in UTC. A naive one is taken to be UTC already."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def utc_z(value) -> str:
    """`value` as 2026-12-03T19:14:39Z. Anything that is not a datetime is
    returned as its string form, unchanged."""
    if isinstance(value, datetime):
        return to_utc(value).strftime(UTC_FMT)
    return "" if value is None else str(value)


_installed = False


def install_utc_timestamps() -> bool:
    """Make botocore parse every timestamp it returns into UTC, for every
    client made after this call, in every session. Idempotent; returns False
    when botocore is not importable (nothing to fix then)."""
    global _installed  # noqa: PLW0603
    if _installed:
        return True
    try:
        import botocore.parsers as _parsers  # noqa: PLC0415
        from botocore.utils import parse_timestamp as _parse  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return False

    def _utc_parse(value):
        return to_utc(_parse(value))

    _utc_parse.__cctl_utc__ = True  # type: ignore[attr-defined]
    _parsers.DEFAULT_TIMESTAMP_PARSER = _utc_parse
    _installed = True
    return True
