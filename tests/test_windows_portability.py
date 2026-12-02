"""Behaviour that differs on Windows, checked on every OS."""
from __future__ import annotations

import importlib.util
import io
import sys
from pathlib import Path

from cloudctl import terminal


class _Stdin(io.StringIO):
    def __init__(self, tty: bool):
        super().__init__("")
        self._tty = tty

    def isatty(self):
        return self._tty


def test_no_prompt_without_a_terminal(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stdin(False))
    assert terminal.stdin_is_interactive() is False
    monkeypatch.setattr(sys, "stdin", None)
    assert terminal.stdin_is_interactive() is False


def test_windows_nul_is_not_a_terminal(monkeypatch):
    # isatty() is True for NUL on Windows; without a console handle, no prompt.
    monkeypatch.setattr(sys, "stdin", _Stdin(True))
    monkeypatch.setattr(terminal.os, "name", "nt")
    assert terminal.stdin_is_interactive() is False


def test_a_posix_tty_is_a_terminal(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stdin(True))
    monkeypatch.setattr(terminal.os, "name", "posix")
    assert terminal.stdin_is_interactive() is True


def _run_module():
    spec = importlib.util.spec_from_file_location(
        "cx_run_eol", Path(__file__).parent.parent / "e2e/complex-app/run.py")
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(Path(spec.origin).parent))
    spec.loader.exec_module(mod)
    return mod


def test_fault_inject_and_revert_keep_crlf_files_crlf(tmp_path, monkeypatch):
    mod = _run_module()
    monkeypatch.setattr(mod, "APP", tmp_path)
    original = b'resource "x" "y" {\r\n  timeout = 30\r\n}\r\n'
    f = tmp_path / "lambda.tf"
    f.write_bytes(original)
    edit = [{"file": "lambda.tf", "before": "  timeout = 30\n", "after": "  timeout = 2\n"}]
    mod._edit(edit, forward=True)
    assert f.read_bytes() == b'resource "x" "y" {\r\n  timeout = 2\r\n}\r\n'
    mod._edit(edit, forward=False)
    assert f.read_bytes() == original


def test_fault_inject_keeps_lf_files_lf(tmp_path, monkeypatch):
    mod = _run_module()
    monkeypatch.setattr(mod, "APP", tmp_path)
    f = tmp_path / "lambda.tf"
    f.write_bytes(b"a\n  timeout = 30\nb\n")
    mod._edit([{"file": "lambda.tf", "before": "  timeout = 30\n", "after": "  timeout = 2\n"}], forward=True)
    assert f.read_bytes() == b"a\n  timeout = 2\nb\n"
