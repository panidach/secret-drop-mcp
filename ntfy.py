"""ntfy.sh as a mailbox: the fallback when the Cloudflare tunnel can't start.

The GitHub Pages form posts the sealed secret to a one-off topic on ntfy.sh with
cache=no, so ntfy only hands it to a live subscriber and stores nothing. This
server subscribes to that topic while the request is pending, opens the secret,
and posts its answer (saved, or what was wrong; never the value) to a reply
topic the page polls. The answer carries an ack only the page and this server
can derive (sealing.KeyPair.ack), so nobody else can fake it. Nothing connects
in to this machine, and ntfy only ever sees ciphertext. Topics are named after
the request id, which only the link carries.
"""
from __future__ import annotations

import http.client
import json
import socket
import threading
import urllib.parse

BASE = "https://ntfy.sh"  # the page (docs/ntfy-client.js, docs/index.html's CSP) names it too
_HOST = urllib.parse.urlsplit(BASE).netloc
READ_TIMEOUT = 75  # ntfy.sh sends a keepalive every 45 s


def topic(request_id: str) -> str:
    return "sd" + request_id


def reply_topic(request_id: str) -> str:
    return topic(request_id) + "-ack"


def _https(timeout: float) -> http.client.HTTPConnection:
    return http.client.HTTPSConnection(_HOST, timeout=timeout)


def publish(topic_name: str, data: dict, timeout: float = 15, connect=_https) -> None:
    """Post a JSON message to a topic (cached, so the page can poll for it). Raises OSError on failure."""
    conn = connect(timeout)
    try:
        conn.request("POST", "/%s?firebase=no" % topic_name, body=json.dumps(data).encode(),
                     headers={"Content-Type": "text/plain"})
        r = conn.getresponse()
        r.read()
        if r.status != 200:
            raise OSError("ntfy answered %d" % r.status)
    except http.client.HTTPException as e:
        raise OSError(str(e) or type(e).__name__) from e
    finally:
        conn.close()


class Subscription:
    """Streams one topic in a thread and hands each message's text to on_message, until stop()."""

    def __init__(self, topic_name: str, on_message, connect=_https):
        self.topic = topic_name
        self._on_message = on_message
        self._connect = connect
        self._stop = threading.Event()
        self.ready = threading.Event()  # set once ntfy confirmed the subscription
        self.error = ""
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def wait_ready(self, timeout: float) -> bool:
        return self.ready.wait(timeout)

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            sock = self._sock
        if sock is not None:
            try:  # unblocks the read in the thread at once
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _run(self) -> None:
        backoff = 1
        while not self._stop.is_set():
            try:
                self._stream()
                backoff = 1
            except Exception as e:  # anything: keep listening while the request is pending
                self.error = "%s: %s" % (type(e).__name__, e) if isinstance(e, OSError) else type(e).__name__
            if self._stop.wait(backoff):
                break
            backoff = min(backoff * 2, 30)

    def _stream(self) -> None:
        conn = self._connect(READ_TIMEOUT)
        try:
            # Connect first and keep the socket: ntfy answers with Connection: close, and then
            # http.client hands the socket to the response and forgets it (conn.sock is None).
            conn.connect()
            with self._lock:
                if self._stop.is_set():
                    return
                self._sock = conn.sock
            conn.request("GET", "/%s/json" % self.topic)
            r = conn.getresponse()
            if r.status != 200:
                raise OSError("ntfy answered %d" % r.status)
            while True:
                line = r.readline()
                if self._stop.is_set() or not line:
                    return  # stopped, or ntfy closed it (then reconnect)
                event = json.loads(line)
                if not isinstance(event, dict):
                    continue
                if event.get("event") == "open":
                    self.ready.set()
                elif event.get("event") == "message" and isinstance(event.get("message"), str):
                    self._on_message(event["message"])
        finally:
            with self._lock:
                self._sock = None
            conn.close()
