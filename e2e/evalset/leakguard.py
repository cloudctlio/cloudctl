"""Leak guard for offline replay: a tiny local HTTPS proxy (CONNECT only).

cctl runs with HTTPS_PROXY pointing here. Connections to the model API (Bedrock,
Anthropic, OpenAI, ...) and to sign-in/identity endpoints pass through; anything
else (a live AWS read the recording didn't cover) is refused and counted. So a
replay can never quietly read the live account, and the count says how often
cctl tried.

If an upstream proxy is already configured (HTTPS_PROXY in the environment when
the guard starts), allowed connections are chained through it.
"""
from __future__ import annotations

import os
import re
import select
import socket
import threading
from collections import Counter
from urllib.parse import urlparse

DEFAULT_ALLOW = (
    r"^(bedrock(-runtime)?(-fips)?\.[a-z0-9-]+\.amazonaws\.com"
    r"|sts(\.[a-z0-9-]+)?\.amazonaws\.com"
    r"|portal\.sso\.[a-z0-9-]+\.amazonaws\.com|oidc\.[a-z0-9-]+\.amazonaws\.com"
    r"|api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com"
    r"|[a-z0-9-]+-aiplatform\.googleapis\.com|oauth2\.googleapis\.com|[a-z0-9-]+\.openai\.azure\.com"
    r"|login\.microsoftonline\.com)$"
)


class LeakGuard:
    def __init__(self, allow: str | None = None, upstream: str | None = None):
        extra = os.environ.get("EVALSET_ALLOW_HOSTS", "")
        self.allow = re.compile(allow or DEFAULT_ALLOW + (f"|^({extra})$" if extra else ""), re.I)
        up = upstream if upstream is not None else (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "")
        self.upstream = urlparse(up) if up else None
        self.blocked: Counter = Counter()
        self.passed: Counter = Counter()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(64)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._serve, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def env(self) -> dict:
        """Environment for the guarded process."""
        return {"HTTPS_PROXY": self.url, "https_proxy": self.url, "HTTP_PROXY": self.url, "http_proxy": self.url,
                "NO_PROXY": "", "no_proxy": ""}

    def __enter__(self) -> "LeakGuard":
        self._t.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass

    def report(self) -> dict:
        return {"blocked": dict(self.blocked), "blocked_total": sum(self.blocked.values()),
                "passed": dict(self.passed)}

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c: socket.socket) -> None:
        try:
            c.settimeout(30)
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 16384:
                chunk = c.recv(4096)
                if not chunk:
                    return
                head += chunk
            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = line.split()
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            if method != "CONNECT":
                host = urlparse(target).hostname or target
                self.blocked[host] += 1
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host, _, port = target.rpartition(":")
            host = host.strip("[]")
            if not self.allow.search(host):
                self.blocked[host] += 1
                c.sendall(b"HTTP/1.1 403 Forbidden (evalset replay: not in the recording)\r\nContent-Length: 0\r\n\r\n")
                return
            self.passed[host] += 1
            if self.upstream:
                u = socket.create_connection((self.upstream.hostname, self.upstream.port or 80), timeout=30)
                req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                if self.upstream.username:
                    import base64  # noqa: PLC0415
                    tok = base64.b64encode(f"{self.upstream.username}:{self.upstream.password or ''}".encode()).decode()
                    req += f"Proxy-Authorization: Basic {tok}\r\n"
                u.sendall((req + "\r\n").encode())
                resp = b""
                while b"\r\n\r\n" not in resp:
                    chunk = u.recv(4096)
                    if not chunk:
                        return
                    resp += chunk
                if b" 200" not in resp.split(b"\r\n", 1)[0]:
                    c.sendall(resp)
                    return
            else:
                u = socket.create_connection((host, int(port or 443)), timeout=30)
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self._pipe(c, u)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    @staticmethod
    def _pipe(a: socket.socket, b: socket.socket) -> None:
        a.settimeout(None)
        b.settimeout(None)
        try:
            while True:
                r, _, _ = select.select([a, b], [], [], 300)
                if not r:
                    return
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (b if s is a else a).sendall(data)
        finally:
            b.close()
