"""Terminal helpers shared by the CLI and the agent."""
from __future__ import annotations

import os
import sys


def stdin_is_interactive() -> bool:
    """True only when a person can answer a prompt on stdin.

    ``isatty()`` alone is not enough on Windows: it is also True for the NUL
    device (stdin redirected from NUL, as schedulers, CI and ``subprocess``
    with ``stdin=DEVNULL`` do), where a prompt would print and read EOF at
    once. There, also require a real console handle."""
    stream = sys.stdin
    try:
        if stream is None or not stream.isatty():
            return False
    except (AttributeError, ValueError, OSError):
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes  # noqa: PLC0415
        import msvcrt  # noqa: PLC0415

        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = ctypes.c_uint32()
        return bool(ctypes.windll.kernel32.GetConsoleMode(ctypes.c_void_p(handle), ctypes.byref(mode)))
    except Exception:  # noqa: BLE001 — can't tell: don't prompt
        return False
