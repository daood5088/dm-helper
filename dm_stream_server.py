#!/usr/bin/env python3
"""
Dailymotion direct-stream helper for DonghuaLand Player.

Dailymotion's CDN only serves its signed HLS manifests to clients whose TLS
handshake looks like a browser. Plain curl/ffmpeg/PHP requests get HTTP 403
with `x-error-code: E005`, no matter which headers or cookies are sent. This
helper performs those upstream requests with curl_cffi's Chrome impersonation
and rewrites every playlist so the browser only ever talks to our own origin
(`/stream/dailymotion/...`).

Flow:

    browser (hls.js) -> PHP /stream/dailymotion/... -> this helper -> DM CDN

Security:
  * binds to 127.0.0.1 only;
  * requires the X-Stream-Token header (shared token file);
  * only fetches https URLs on dailymotion.com / dmcdn.net.

Usage:
    python bin/dm_stream_server.py                 # listen on 127.0.0.1:8899
    python bin/dm_stream_server.py --port 8900
    python bin/dm_stream_server.py --self-test xc5senu

Requires:
    python -m pip install curl_cffi
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import re
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

try:
    from curl_cffi import requests as cffi
except ImportError:  # pragma: no cover - depends on the host install
    sys.exit(
        "curl_cffi is required for Dailymotion direct playback.\n"
        "Install it with:  python -m pip install curl_cffi\n"
        "Without it the player automatically falls back to the Dailymotion Web SDK embed."
    )

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN_FILE = os.path.join(ROOT, "storage", "dm-stream.token")
PROXY_BASE = "/stream/dailymotion"
IMPERSONATE = "chrome"
TIMEOUT = 30

ALLOWED_EXACT = {"dailymotion.com", "dmcdn.net", "dai.ly"}
ALLOWED_SUFFIXES = (".dailymotion.com", ".dmcdn.net")

_print_lock = threading.Lock()
SESSION_POOL_SIZE = 8
SESSION_POOL: "queue.LifoQueue" = queue.LifoQueue()


def log(message: str) -> None:
    with _print_lock:
        sys.stderr.write("[dm-stream] " + message + "\n")
        sys.stderr.flush()


def load_token() -> str:
    """Read the shared token from env or file (creating file on first local run)."""
    env = os.environ.get("DM_STREAM_TOKEN", "").strip()
    if env:
        return env

    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as handle:
            token = handle.read().strip()
            if token:
                return token
    except FileNotFoundError:
        pass

    token = secrets.token_hex(24)
    os.makedirs(os.path.dirname(TOKEN_FILE), exist_ok=True)
    with open(TOKEN_FILE, "w", encoding="utf-8") as handle:
        handle.write(token)
    if os.name == "posix":
        os.chmod(TOKEN_FILE, 0o600)
    log("generated " + TOKEN_FILE)
    return token


def host_allowed(url: str) -> bool:
    try:
        parts = urlparse(url)
    except ValueError:
        return False

    if parts.scheme != "https" or not parts.hostname:
        return False
    if parts.port not in (None, 443):
        return False

    host = parts.hostname.lower().rstrip(".")
    return host in ALLOWED_EXACT or host.endswith(ALLOWED_SUFFIXES)


def new_session():
    """Borrow an impersonating session so TLS connections get reused."""
    try:
        return SESSION_POOL.get_nowait()
    except queue.Empty:
        return cffi.Session(impersonate=IMPERSONATE)


def release_session(session) -> None:
    if SESSION_POOL.qsize() < SESSION_POOL_SIZE:
        SESSION_POOL.put_nowait(session)


def fetch(url: str, video_id: str | None, timeout: int = TIMEOUT):
    """GET through a pooled Chrome-impersonating session."""
    session = new_session()
    try:
        response = session.get(url, headers=upstream_headers(video_id), timeout=timeout)
    except Exception:
        # Stale keep-alive connection: rebuild once.
        session = cffi.Session(impersonate=IMPERSONATE)
        response = session.get(url, headers=upstream_headers(video_id), timeout=timeout)

    release_session(session)
    return response


def upstream_headers(video_id: str | None) -> dict[str, str]:
    referer = "https://www.dailymotion.com/"
    if video_id:
        referer = "https://www.dailymotion.com/video/" + video_id
    return {"Accept": "*/*", "Referer": referer}


def resolve_master(video_id: str) -> tuple[str, bytes]:
    """Ask Dailymotion for the signed HLS master and return (url, body)."""
    metadata_url = "https://www.dailymotion.com/player/metadata/video/" + video_id
    metadata = fetch(metadata_url, video_id)

    if metadata.status_code != 200:
        raise RuntimeError(f"metadata answered HTTP {metadata.status_code}")

    payload = metadata.json()
    if payload.get("protected_delivery"):
        raise RuntimeError("this Dailymotion video uses protected delivery")

    qualities = payload.get("qualities") or {}
    master_url = None
    for key in ("auto", "1080", "720", "480", "380", "240"):
        for entry in qualities.get(key) or []:
            candidate = entry.get("url")
            if candidate:
                master_url = candidate
                break
        if master_url:
            break

    if not master_url:
        raise RuntimeError("no HLS playlist in the metadata response")

    master = fetch(master_url, video_id)
    if master.status_code != 200:
        raise RuntimeError(f"manifest answered HTTP {master.status_code}")

    return master_url, master.content


def proxy_url(target: str, video_id: str | None) -> str:
    """Turn an upstream URL into a same-origin URL served by our PHP app."""
    target = target.split("#", 1)[0]
    query = {"u": target}
    if video_id:
        query["v"] = video_id
    return PROXY_BASE + "/seg?" + urlencode(query)


def rewrite_playlist(text: str, base_url: str, video_id: str | None) -> str:
    """Rewrite a master or media playlist so all URLs go through our proxy."""
    output: list[str] = []

    for raw in text.splitlines():
        line = raw.strip()

        if not line:
            output.append("")
            continue

        if line.startswith("#"):
            def replace_uri(match: re.Match[str]) -> str:
                target = urljoin(base_url, match.group(1))
                return 'URI="' + proxy_url(target, video_id) + '"'

            output.append(re.sub(r'URI="([^"]+)"', replace_uri, raw))
            continue

        output.append(proxy_url(urljoin(base_url, line), video_id))

    return "\n".join(output) + "\n"


def looks_like_playlist(content_type: str, body: bytes) -> bool:
    if "mpegurl" in (content_type or "").lower():
        return True
    return body.lstrip()[:7] == b"#EXTM3U"


class Handler(BaseHTTPRequestHandler):
    server_version = "DonghuaLandDM/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003 - silence default logging
        return

    # -- response helpers -------------------------------------------------

    def send_body(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status: int, payload: dict) -> None:
        self.send_body(status, json.dumps(payload).encode("utf-8"), "application/json")

    def authorised(self) -> bool:
        supplied = self.headers.get("X-Stream-Token", "")
        return secrets.compare_digest(supplied, self.server.token)

    # -- routing ----------------------------------------------------------

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self.send_json(200, {"ok": True, "version": 1})
            return

        if not self.authorised():
            self.send_json(401, {"error": "unauthorised"})
            return

        try:
            match = re.fullmatch(r"/master/([A-Za-z0-9]{1,64})\.m3u8", parsed.path)
            if match:
                self.serve_master(match.group(1))
                return

            if parsed.path == "/seg":
                self.serve_segment(parse_qs(parsed.query))
                return
        except Exception as exc:  # upstream/network failures
            log(f"{parsed.path} failed: {exc}")
            self.send_json(502, {"error": str(exc)})
            return

        self.send_json(404, {"error": "not found"})

    # -- endpoints --------------------------------------------------------

    def serve_master(self, video_id: str) -> None:
        master_url, body = resolve_master(video_id)
        text = body.decode("utf-8", "replace")

        if not text.lstrip().startswith("#EXTM3U"):
            raise RuntimeError("upstream manifest was not an HLS playlist")

        rewritten = rewrite_playlist(text, master_url, video_id)
        self.send_body(200, rewritten.encode("utf-8"), "application/vnd.apple.mpegurl")

    def serve_segment(self, query: dict) -> None:
        url = (query.get("u") or [""])[0]
        video_id = (query.get("v") or [""])[0] or None

        if not host_allowed(url):
            self.send_json(400, {"error": "host not allowed"})
            return

        response = fetch(url, video_id)

        if response.status_code != 200:
            raise RuntimeError(f"upstream answered HTTP {response.status_code}")

        content_type = response.headers.get("content-type", "")
        body = response.content

        if looks_like_playlist(content_type, body):
            text = rewrite_playlist(body.decode("utf-8", "replace"), url, video_id)
            self.send_body(200, text.encode("utf-8"), "application/vnd.apple.mpegurl")
            return

        if not content_type:
            content_type = "video/mp4" if url.endswith(".m4s") else "application/octet-stream"

        self.send_body(200, body, content_type)


class StreamServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
            return
        log(f"request error from {client_address}: {exc}")


def self_test(video_id: str) -> int:
    try:
        master_url, body = resolve_master(video_id)
    except Exception as exc:
        log(f"self-test failed: {exc}")
        return 1

    text = body.decode("utf-8", "replace")
    variants = [line for line in text.splitlines() if line and not line.startswith("#")]
    print(f"master: {master_url[:100]}...")
    print(f"bytes:  {len(body)}")
    print(f"variants: {len(variants)}")
    for line in variants[:5]:
        print("  " + line[:110])
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Dailymotion direct-stream helper")
    parser.add_argument("--host", default=os.environ.get("DM_STREAM_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", os.environ.get("DM_STREAM_PORT", "8899"))))
    parser.add_argument("--self-test", metavar="VIDEO_ID", help="resolve one video and exit")
    args = parser.parse_args()

    token = load_token()

    if args.self_test:
        return self_test(args.self_test)

    server = StreamServer((args.host, args.port), Handler)
    server.token = token

    log(f"listening on http://{args.host}:{args.port}")
    log(f"token file: {TOKEN_FILE}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("stopping")
    finally:
        server.server_close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
