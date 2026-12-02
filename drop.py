"""One-time secret requests, the ways the form reaches this server, and writes to ~/.config/secrets.

A request is a random id the form posts to. It takes one secret and is then
done; an unused one expires. A secret's value is never logged, printed or
returned, only its length.

The form (docs/, on GitHub Pages) reaches this server one of two ways, opened
only while a request needs it:

- cloudflare: a Cloudflare quick tunnel to a receiver on 127.0.0.1 (tunnel.py).
- ntfy: a one-off ntfy.sh topic this server subscribes to (ntfy.py). The
  fallback when the tunnel can't start, e.g. Cloudflare answering 429.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import ntfy
from sealing import KeyPair
from tunnel import Tunnel

PAGE_URL = os.environ.get("SECRET_DROP_PAGE_URL", "https://porraphitchuasuk.github.io/secret-drop-mcp/")
PAGE_ORIGIN = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(PAGE_URL))
KEY_PATH = Path(os.environ.get("SECRET_DROP_KEY", "~/.config/secret-drop/key.pem")).expanduser()
SECRETS_DIR = Path(os.environ.get("SECRET_DROP_DIR", "~/.config/secrets")).expanduser()
# Optional command that sends a message straight to the user, run as: NOTIFY <text> <label> <url>.
# It must exit 0 only when sent. Then the link never has to pass through the chat.
NOTIFY = os.environ.get("SECRET_DROP_NOTIFY", "")

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_POST_PATH = re.compile(r"/r/([A-Za-z0-9_-]{32})")
_RATE_LIMITED = re.compile(r"status 429\b|429 Too Many Requests|status_code=\"?429\b")
WAYS = ("cloudflare", "ntfy")
NTFY_READY_TIMEOUT = 10  # seconds to wait for ntfy.sh to confirm a subscription
MAX_BODY = 64 * 1024
MAX_SECRET = 32 * 1024
MAX_FAILURES = 5
STOP_DELAY = 3  # seconds, so the last response gets out before the tunnel goes down


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


@dataclass
class Request:
    id: str
    name: str
    prefix: str
    note: str
    expires_at: float
    status: str = "pending"  # pending | saved | expired | cancelled
    saved_at: float | None = None
    length: int | None = None
    failures: int = 0
    via: str = "cloudflare"  # cloudflare | ntfy
    fallback_reason: str = ""

    def info(self) -> dict:
        d = {"request_id": self.id, "name": self.name, "status": self.status, "via": self.via,
             "expires_at": _iso(self.expires_at)}
        if self.fallback_reason:
            d["fallback_reason"] = self.fallback_reason
        if self.status == "saved":
            d.update(saved_at=_iso(self.saved_at), length=self.length, path=str(SECRETS_DIR / self.name))
        return d


def write_secret(name: str, value: str) -> Path:
    """Atomically write SECRETS_DIR/<name> (mode 600), keeping the old value as <name>.prev."""
    SECRETS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(SECRETS_DIR, 0o700)
    path = SECRETS_DIR / name
    tmp = SECRETS_DIR / (".%s.%s.tmp" % (name, secrets.token_hex(4)))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
    if path.exists():
        os.replace(path, SECRETS_DIR / (name + ".prev"))
    os.replace(tmp, path)
    return path


def deliver(req: Request, link: str) -> tuple[bool, str]:
    """Send the form link to the user with NOTIFY. Returns (sent, why not)."""
    if not NOTIFY:
        return False, "SECRET_DROP_NOTIFY is not set"
    text = "🔐 Claude is asking for a secret: *%s*" % req.name
    if req.note:
        text += "\n" + req.note
    text += "\nThe link works once, for %d minutes." % max(1, round((req.expires_at - time.time()) / 60))
    try:
        # Output is captured: on failure the notifier may print the link, and stdout here may be MCP's.
        r = subprocess.run([NOTIFY, text, "Open the secret form", link],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    if r.returncode == 0:
        return True, ""
    return False, (r.stderr.strip().splitlines() or ["%s exited %d" % (NOTIFY, r.returncode)])[-1]


def list_secrets() -> list:
    if not SECRETS_DIR.is_dir():
        return []
    out = []
    for p in sorted(SECRETS_DIR.iterdir()):
        if NAME.fullmatch(p.name) and p.is_file():
            st = p.stat()
            out.append({"name": p.name, "path": str(p), "bytes": st.st_size, "modified": _iso(st.st_mtime),
                        "has_previous": (SECRETS_DIR / (p.name + ".prev")).exists()})
    return out


class Dropbox:
    def __init__(self, keys: KeyPair | None = None, tunnel: Tunnel | None = None,
                 subscribe=None, publish=None):
        """subscribe(topic, on_message) and publish(topic, data) default to ntfy.sh (ntfy.py)."""
        self._key_pair = keys
        self.tunnel = tunnel or Tunnel()
        self._subscribe = subscribe or ntfy.Subscription
        self._publish = publish or ntfy.publish
        self._requests: dict[str, Request] = {}
        self._changed = threading.Condition()
        # Held across "add a request + open its way in" and "nothing pending that way -> close it".
        self._tunnel_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._subscriptions: dict = {}  # request id -> ntfy subscription

    @property
    def keys(self) -> KeyPair:
        if self._key_pair is None:
            if not KEY_PATH.exists():
                raise RuntimeError("no key at %s - run: server.py init-key" % KEY_PATH)
            self._key_pair = KeyPair.load(KEY_PATH)
        return self._key_pair

    def create(self, name: str, prefix: str = "", note: str = "", minutes: int = 15,
               via: str = "auto") -> tuple[Request, str]:
        """Open a request and return it with the form link for the user.

        via: "auto" tries the Cloudflare tunnel, then ntfy.sh; "cloudflare" or "ntfy" uses only that.
        request.via is the way it got; after a fallback, request.fallback_reason says why."""
        if not NAME.fullmatch(name or ""):
            raise ValueError("name must be lowercase letters, digits and dashes (max 64), e.g. gchat-webhook")
        if via != "auto" and via not in WAYS:
            raise ValueError('via must be "auto", "cloudflare" or "ntfy"')
        page_ways = self._check_published_key()
        failed: list[str] = []
        with self._tunnel_lock:
            for way in (WAYS if via == "auto" else (via,)):
                if way not in page_ways:
                    # An older page would call the link incomplete, or its CSP would block ntfy.sh.
                    failed.append("%s: the published page doesn't support it yet (push docs/)" % way)
                    continue
                req = self._add(name, prefix, note, minutes, way, "; ".join(failed))
                try:
                    if way == "cloudflare":
                        fragment = {"t": urllib.parse.urlsplit(self._start_tunnel()).netloc}
                    else:
                        self._listen_ntfy(req.id)
                        fragment = {"r": "ntfy"}
                except Exception as e:
                    with self._changed:
                        del self._requests[req.id]
                    failed.append("%s: %s" % (way, e))
                    continue
                fragment.update(i=req.id, n=name, p=req.prefix, m=req.note)
                return req, PAGE_URL + "#" + urllib.parse.urlencode(fragment, quote_via=urllib.parse.quote)
        self._later(0, self._stop_if_idle)
        raise RuntimeError("couldn't open the form: " + " | ".join(failed))

    def _add(self, name: str, prefix: str, note: str, minutes: int, via: str = "cloudflare",
             fallback_reason: str = "") -> Request:
        minutes = max(1, min(int(minutes), 60))
        req = Request(id=secrets.token_urlsafe(24), name=name, prefix=prefix or "", note=note or "",
                      expires_at=time.time() + minutes * 60, via=via, fallback_reason=fallback_reason)
        with self._changed:
            self._requests[req.id] = req
        self._later(minutes * 60, self._expire, req.id)
        return req

    def _start_tunnel(self) -> str:
        try:
            return self.tunnel.start(self._receiver_port())
        except RuntimeError as e:
            lines = [line for line in str(e).split(" | ") if _RATE_LIMITED.search(line)]
            if lines:
                raise RuntimeError("Cloudflare is refusing new quick tunnels from this IP for now (429): %s"
                                   % lines[-1][-200:]) from e
            raise

    def _listen_ntfy(self, request_id: str) -> None:
        """Subscribe to the request's ntfy topic; raises unless ntfy.sh confirms in time. Call with _tunnel_lock."""
        sub = self._subscribe(ntfy.topic(request_id), lambda text: self._from_ntfy(request_id, text))
        if not sub.wait_ready(NTFY_READY_TIMEOUT):
            sub.stop()
            raise RuntimeError("ntfy.sh didn't confirm the subscription (%s)" % (sub.error or "timed out"))
        self._subscriptions[request_id] = sub

    def _from_ntfy(self, request_id: str, text: str) -> None:
        """One message on a request's topic: open it like a POST, then answer on the reply topic.

        The answer carries the ack only the sending page can also derive, so the page ignores
        answers anyone else posts there. A message without a usable key gets no answer."""
        try:
            msg = json.loads(text)
            if not isinstance(msg, dict):
                return
            try:
                ack = self.keys.ack(msg, request_id)
            except (ValueError, TypeError, KeyError):
                return
            try:
                code, body = self.receive(request_id, msg)
            except Exception as e:  # e.g. the secret couldn't be written: say so rather than go quiet
                print("secret-drop: saving a secret from ntfy failed: %s" % type(e).__name__, file=sys.stderr)
                code, body = 500, {"error": "The server couldn't save it. Ask whoever sent you the link."}
            # The reply topic is public to anyone with the id, and cached for hours: no name, never the value.
            answer = {"ack": ack, "code": code, **{k: v for k, v in body.items() if k in ("ok", "length", "error")}}
            for attempt in range(2):
                try:
                    self._publish(ntfy.reply_topic(request_id), answer)
                    return
                except OSError:
                    if attempt == 0:
                        time.sleep(1)
        except Exception:
            pass  # never let one message end the subscription; the page offers to send again

    def _check_published_key(self) -> tuple:
        """Refuse to hand out a link if the page would encrypt to a different key.
        Returns the ways the published page supports (docs/pubkey.json `ways`)."""
        url = urllib.parse.urljoin(PAGE_URL, "pubkey.json") + "?t=%d" % time.time()
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                published = json.load(r)
        except (OSError, ValueError) as e:
            raise RuntimeError("could not fetch the published key %s: %s" % (url, e)) from e
        if published.get("key") != self.keys.public_b64u:
            raise RuntimeError("%s has key %s but this server's is %s - push docs/pubkey.json and wait for Pages"
                               % (url, published.get("kid"), self.keys.kid))
        ways = published.get("ways")
        return tuple(ways) if isinstance(ways, list) else ("cloudflare",)

    def receive(self, request_id: str, payload: dict) -> tuple[int, dict]:
        """Handle one POST from the form: (HTTP status, JSON body)."""
        with self._changed:
            req = self._requests.get(request_id)
            if req and req.status == "pending" and time.time() >= req.expires_at:
                self._finish(req, "expired")
            if not req or req.status != "pending":
                return 410, {"error": "This link has expired or was already used. Ask for a new one."}
            if payload.get("kid") != self.keys.kid:
                return 409, {"error": "This page has an old copy of the server's key. Reload it and try again."}
            try:
                value = self.keys.open(payload, req.id, req.name).strip()
            except ValueError:
                req.failures += 1
                if req.failures >= MAX_FAILURES:
                    self._finish(req, "cancelled")
                return 400, {"error": "The server couldn't decrypt that. Reload the page and try again."}
            if not value:
                return 422, {"error": "That was empty."}
            if len(value) > MAX_SECRET:
                return 413, {"error": "That's too long (max %d characters)." % MAX_SECRET}
            if req.prefix and not value.startswith(req.prefix):
                return 422, {"error": "That doesn't look right: it should start with %s" % req.prefix}
            write_secret(req.name, value)
            req.saved_at, req.length = time.time(), len(value)
            self._finish(req, "saved")
            return 200, {"ok": True, "name": req.name, "length": req.length}

    def status(self, request_id: str, wait_seconds: float = 0) -> dict:
        """The request's info; with wait_seconds, block until it's no longer pending (max 300s)."""
        deadline = time.monotonic() + max(0, min(wait_seconds, 300))
        with self._changed:
            while True:
                req = self._requests.get(request_id)
                if req is None:
                    return {"request_id": request_id, "status": "unknown",
                            "detail": "not a request of this server (each session runs its own)"}
                if req.status == "pending" and time.time() >= req.expires_at:
                    self._finish(req, "expired")
                left = deadline - time.monotonic()
                if req.status != "pending" or left <= 0:
                    return req.info()
                self._changed.wait(min(left, max(0.1, req.expires_at - time.time())))

    def cancel(self, request_id: str) -> dict:
        with self._changed:
            req = self._requests.get(request_id)
            if req and req.status == "pending":
                self._finish(req, "cancelled")
        return self.status(request_id)

    def close(self) -> None:
        with self._tunnel_lock:
            self.tunnel.stop()
            for sub in self._subscriptions.values():
                sub.stop()
            self._subscriptions.clear()
        if self._server:
            self._server.shutdown()

    def _expire(self, request_id: str) -> None:
        with self._changed:
            req = self._requests.get(request_id)
            if req and req.status == "pending":
                self._finish(req, "expired")

    def _finish(self, req: Request, status: str) -> None:
        """Call with self._changed held."""
        req.status = status
        self._changed.notify_all()
        self._later(STOP_DELAY, self._stop_if_idle)

    def _stop_if_idle(self) -> None:
        """Close each way in that no pending request needs any more."""
        with self._tunnel_lock:
            with self._changed:
                pending = {i for i, r in self._requests.items() if r.status == "pending"}
                tunnel_needed = any(self._requests[i].via == "cloudflare" for i in pending)
            for request_id in [i for i in self._subscriptions if i not in pending]:
                self._subscriptions.pop(request_id).stop()
            if not tunnel_needed:
                self.tunnel.stop()

    @staticmethod
    def _later(seconds: float, fn, *args) -> None:
        t = threading.Timer(seconds, fn, args)
        t.daemon = True
        t.start()

    def _receiver_port(self) -> int:
        if self._server is None:
            self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            self._server.box = self
            threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self._server.server_address[1]


class _Handler(BaseHTTPRequestHandler):
    server_version = "secret-drop"
    sys_version = ""

    def log_message(self, format, *args):
        pass  # request paths carry the one-time id

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", PAGE_ORIGIN)
        self.send_header("Vary", "Origin")

    def _reply(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self._cors()
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            self._reply(200, {"ok": True})
        else:
            self._reply(404, {"error": "not found"})

    def do_OPTIONS(self):
        if not _POST_PATH.fullmatch(self.path):
            return self._reply(404, {"error": "not found"})
        self.send_response(204)
        self._cors()
        self.send_header("Access-Control-Allow-Methods", "POST")
        self.send_header("Access-Control-Allow-Headers", "content-type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        m = _POST_PATH.fullmatch(self.path)
        if not m:
            return self._reply(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY:
            return self._reply(413, {"error": "bad or missing Content-Length"})
        try:
            payload = json.loads(self.rfile.read(n))
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            return self._reply(400, {"error": "bad request"})
        self._reply(*self.server.box.receive(m.group(1), payload))
