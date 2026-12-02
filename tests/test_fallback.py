"""The ntfy.sh fallback: when it's used, how a message on the topic becomes a saved secret,
the real ntfy.Subscription against a local stream, and the page's ntfy client (in node).

A fake tunnel stands in for cloudflared, and fake subscribe/publish functions for ntfy.sh.

    .venv/bin/python -m unittest discover -s tests
"""
import http.client
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import drop  # noqa: E402
import ntfy  # noqa: E402
from sealing import KeyPair  # noqa: E402

HAS_NODE = bool(shutil.which("node"))
RATE_LIMITED = ("cloudflared did not come up: INF Requesting new quick Tunnel on trycloudflare.com... | "
                "quick tunnel provisioning failed with status 429: [10000] Tunnelstore request failed")


def node_seal_with_ack(keys, request_id, name, secret):
    """docs/seal.js's sealWithAck, run exactly as the browser would."""
    code = ("import {sealWithAck} from %s; const [k, i, n, s] = process.argv.slice(1);"
            "console.log(JSON.stringify(await sealWithAck(k, i, n, s)));"
            % json.dumps((ROOT / "docs" / "seal.js").as_uri()))
    out = subprocess.run(["node", "--no-warnings", "--input-type=module", "-e", code,
                          keys.public_b64u, request_id, name, secret], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)


class FakeTunnel:
    def __init__(self, error=None):
        self.error, self.running = error, False

    def start(self, port):
        if self.error:
            raise RuntimeError(self.error)
        self.running = True
        return "https://abc-def.trycloudflare.com"

    def stop(self):
        self.running = False


class FakeSubscription:
    ready_default = True
    made = []

    def __init__(self, topic, on_message):
        self.topic, self.on_message = topic, on_message
        self.stopped, self.error = False, "" if self.ready_default else "connection refused"
        FakeSubscription.made.append(self)

    def wait_ready(self, timeout):
        return self.ready_default

    def stop(self):
        self.stopped = True


class Base(unittest.TestCase):
    page_ways = ("cloudflare", "ntfy")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = drop.SECRETS_DIR, drop.STOP_DELAY
        drop.SECRETS_DIR = Path(self.tmp.name) / "secrets"
        drop.STOP_DELAY = 0.05
        FakeSubscription.ready_default = True
        FakeSubscription.made = []
        self.keys = KeyPair.create(Path(self.tmp.name) / "key.pem")
        self.tunnel = FakeTunnel()
        self.published = []
        self.box = drop.Dropbox(keys=self.keys, tunnel=self.tunnel, subscribe=FakeSubscription,
                                publish=lambda topic, data: self.published.append((topic, data)))
        self.box._check_published_key = lambda: self.page_ways  # the GitHub page isn't fetched in tests

    def tearDown(self):
        self.box.close()
        drop.SECRETS_DIR, drop.STOP_DELAY = self._saved
        self.tmp.cleanup()

    @staticmethod
    def fragment(link):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).fragment))


class Choosing(Base):
    def test_cloudflare_first(self):
        req, link = self.box.create("hook")
        self.assertEqual((req.via, req.fallback_reason), ("cloudflare", ""))
        self.assertEqual(self.fragment(link)["t"], "abc-def.trycloudflare.com")
        self.assertEqual(FakeSubscription.made, [], "ntfy isn't touched while the tunnel works")

    def test_falls_back_to_ntfy_when_the_tunnel_is_refused(self):
        self.tunnel.error = RATE_LIMITED
        req, link = self.box.create("hook", "x", "a note", 15)
        self.assertEqual(req.via, "ntfy")
        self.assertIn("(429): quick tunnel provisioning failed with status 429", req.fallback_reason)
        self.assertEqual(req.info()["fallback_reason"], req.fallback_reason)
        f = self.fragment(link)
        self.assertTrue(link.startswith(drop.PAGE_URL + "#"))
        self.assertEqual((f["r"], f["i"], f["n"], f["p"], f["m"]), ("ntfy", req.id, "hook", "x", "a note"))
        self.assertNotIn("t", f)
        self.assertEqual(FakeSubscription.made[-1].topic, ntfy.topic(req.id))

    def test_a_port_number_with_429_in_it_is_not_rate_limiting(self):
        self.tunnel.error = "cloudflared did not come up: INF origin url:http://127.0.0.1:34291 | ERR dial tcp: i/o timeout"
        with self.assertRaises(RuntimeError) as e:
            self.box.create("hook", via="cloudflare")
        self.assertNotIn("refusing", str(e.exception))
        self.assertIn("i/o timeout", str(e.exception), "the real cloudflared detail is kept")

    def test_both_failing_says_why_for_each_and_leaves_nothing_pending(self):
        self.tunnel.error = RATE_LIMITED
        FakeSubscription.ready_default = False
        with self.assertRaises(RuntimeError) as e:
            self.box.create("hook")
        self.assertIn("cloudflare: Cloudflare is refusing", str(e.exception))
        self.assertIn("ntfy: ntfy.sh didn't confirm", str(e.exception))
        self.assertTrue(FakeSubscription.made[-1].stopped)
        self.assertFalse(any(r.status == "pending" for r in self.box._requests.values()))

    def test_only_the_way_asked_for(self):
        req, _ = self.box.create("hook", via="ntfy")
        self.assertEqual(req.via, "ntfy")
        self.assertFalse(self.tunnel.running)
        self.tunnel.error = RATE_LIMITED
        made = len(FakeSubscription.made)
        with self.assertRaises(RuntimeError):
            self.box.create("other", via="cloudflare")
        self.assertEqual(len(FakeSubscription.made), made, "no ntfy fallback when cloudflare was asked for")
        with self.assertRaises(ValueError):
            self.box.create("hook", via="pigeon")

    def test_cancel_or_expiry_stops_only_that_subscription(self):
        tunnel_req, _ = self.box.create("a")
        ntfy_req, _ = self.box.create("b", via="ntfy")
        expiring, _ = self.box.create("c", via="ntfy")
        sub_b, sub_c = FakeSubscription.made
        self.box.cancel(ntfy_req.id)
        self.box._expire(expiring.id)
        time.sleep(0.3)
        self.assertTrue(sub_b.stopped and sub_c.stopped)
        self.assertTrue(self.tunnel.running, "the cloudflare request still needs the tunnel")
        self.box.cancel(tunnel_req.id)
        time.sleep(0.3)
        self.assertFalse(self.tunnel.running)

    def test_close_stops_subscriptions(self):
        self.box.create("b", via="ntfy")
        self.box.close()
        self.assertTrue(FakeSubscription.made[-1].stopped)


class OldPage(Base):
    page_ways = ("cloudflare",)  # Pages still serves a page without ntfy

    def test_no_ntfy_link_until_the_page_supports_it(self):
        self.tunnel.error = RATE_LIMITED
        with self.assertRaises(RuntimeError) as e:
            self.box.create("hook")
        self.assertIn("ntfy: the published page doesn't support it yet", str(e.exception))
        self.assertEqual(FakeSubscription.made, [])


@unittest.skipUnless(HAS_NODE, "node is needed to run docs/seal.js as the browser would")
class Messages(Base):
    def setUp(self):
        super().setUp()
        self.req, _ = self.box.create("sendgrid", "SG.", "", 15, via="ntfy")
        self.sub = FakeSubscription.made[-1]

    def send(self, secret):
        out = node_seal_with_ack(self.keys, self.req.id, self.req.name, secret)
        self.sub.on_message(json.dumps(dict(out["sealed"], kid=self.keys.kid)))
        return out["ack"]

    def test_ack_matches_between_browser_and_server(self):
        out = node_seal_with_ack(self.keys, "r" * 32, "hook", "v")
        self.assertEqual(self.keys.ack(out["sealed"], "r" * 32), out["ack"])
        self.assertNotEqual(self.keys.ack(out["sealed"], "s" * 32), out["ack"], "bound to the request")
        self.assertNotIn("ack", out["sealed"], "the ack is never part of what's sent")

    def test_a_message_saves_the_secret_and_answers_with_the_ack_only(self):
        ack = self.send("SG.abc-secret")
        self.assertEqual((drop.SECRETS_DIR / "sendgrid").read_text(), "SG.abc-secret")
        self.assertEqual(self.box.status(self.req.id)["status"], "saved")
        [(topic, answer)] = self.published
        self.assertEqual(topic, ntfy.reply_topic(self.req.id))
        self.assertEqual(answer, {"ack": ack, "code": 200, "ok": True, "length": 13})
        time.sleep(0.3)
        self.assertTrue(self.sub.stopped, "the subscription ends once nothing is pending")

    def test_a_wrong_value_is_answered_and_the_request_stays_open(self):
        ack = self.send("not-a-key")
        [(_, answer)] = self.published
        self.assertEqual((answer["ack"], answer["code"]), (ack, 422))
        self.assertIn("should start with SG.", answer["error"])
        self.assertNotIn("not-a-key", json.dumps(answer))
        self.assertEqual(self.box.status(self.req.id)["status"], "pending")
        self.assertFalse(self.sub.stopped)

    def test_messages_without_a_usable_key_get_no_answer(self):
        for text in ("hello", "[]", "null", json.dumps({"v": 1, "epk": "AA", "iv": "AA", "ct": "AA"})):
            self.sub.on_message(text)
        self.assertEqual(self.published, [])
        self.assertFalse((drop.SECRETS_DIR / "sendgrid").exists())

    def test_a_save_that_fails_is_answered_not_silent(self):
        def broken(name, value):
            raise OSError("disk full")
        saved, drop.write_secret = drop.write_secret, broken
        try:
            ack = self.send("SG.abc")
        finally:
            drop.write_secret = saved
        [(_, answer)] = self.published
        self.assertEqual((answer["ack"], answer["code"]), (ack, 500))
        self.assertNotIn("SG.abc", json.dumps(answer))

    def test_a_failed_answer_is_retried_once_and_never_loses_the_secret(self):
        calls = []

        def down(topic, data):
            calls.append(topic)
            raise OSError("ntfy is down")
        self.box._publish = down
        self.send("SG.abc")
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.box.status(self.req.id)["status"], "saved")


class _Stream(BaseHTTPRequestHandler):
    """A tiny ntfy: GET /<topic>/json streams events with Connection: close, POST answers per `post_status`."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        srv = self.server
        srv.connects += 1
        if srv.get_status != 200:
            self.send_response(srv.get_status)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b'{"event":"open"}\n')
        self.wfile.flush()
        for line in srv.lines:
            self.wfile.write(line.encode() + b"\n")
            self.wfile.flush()
        if srv.hold:
            srv.release.wait(10)  # like ntfy: the stream stays open between keepalives

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(self.server.post_status)
        self.end_headers()


class RealSubscription(unittest.TestCase):
    def setUp(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Stream)
        self.srv.daemon_threads = True
        self.srv.get_status, self.srv.post_status, self.srv.connects = 200, 200, 0
        self.srv.lines, self.srv.hold, self.srv.release = [], True, threading.Event()
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        port = self.srv.server_address[1]
        self.connect = lambda timeout: http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        self.got = []

    def tearDown(self):
        self.srv.release.set()
        self.srv.shutdown()
        self.srv.server_close()

    def test_ready_messages_and_a_prompt_stop(self):
        self.srv.lines = ['{"event":"keepalive"}', '{"event":"message","message":"one"}', '[1,2]',
                          '{"event":"message","message":"two"}']
        sub = ntfy.Subscription("t", self.got.append, connect=self.connect)
        self.assertTrue(sub.wait_ready(5))
        for _ in range(50):
            if len(self.got) == 2:
                break
            time.sleep(0.05)
        self.assertEqual(self.got, ["one", "two"], "non-object lines are skipped, not fatal")
        started = time.monotonic()
        sub.stop()
        sub.thread.join(2)
        self.assertFalse(sub.thread.is_alive())
        self.assertLess(time.monotonic() - started, 1, "stop() interrupts the open stream at once")

    def test_reconnects_after_the_stream_ends_and_survives_a_bad_handler(self):
        self.srv.hold = False  # each stream ends right away
        self.srv.lines = ['{"event":"message","message":"boom"}']

        def handler(text):
            self.got.append(text)
            raise RuntimeError("handler bug")
        sub = ntfy.Subscription("t", handler, connect=self.connect)
        for _ in range(60):
            if self.srv.connects >= 2:
                break
            time.sleep(0.05)
        sub.stop()
        self.assertGreaterEqual(self.srv.connects, 2, "it reconnects")
        self.assertEqual(sub.error, "RuntimeError", "recorded without the message text")

    def test_non_200_is_recorded_and_not_ready(self):
        self.srv.get_status = 403
        sub = ntfy.Subscription("t", self.got.append, connect=self.connect)
        self.assertFalse(sub.wait_ready(0.5))
        sub.stop()
        self.assertIn("ntfy answered 403", sub.error)

    def test_publish_raises_on_non_200(self):
        ntfy.publish("t", {"a": 1}, connect=self.connect)
        self.srv.post_status = 429
        with self.assertRaises(OSError):
            ntfy.publish("t", {"a": 1}, connect=self.connect)


@unittest.skipUnless(HAS_NODE, "node is needed to run docs/ntfy-client.js")
class PageClient(unittest.TestCase):
    """docs/ntfy-client.js with a scripted fetch: what the page decides from the reply topic."""

    def run_client(self, acks, polls, message_size=10):
        script = """
import { sendViaNtfy } from %s;
const [acks, polls, size] = JSON.parse(process.argv[1]);
const calls = [];
let i = 0;
const fetch = async (url, opts = {}) => {
  calls.push([url, opts.method || 'GET']);
  if (opts.method === 'POST') return { ok: true, status: 200 };
  const lines = (polls[Math.min(i++, polls.length - 1)] || []).map((m) => JSON.stringify({ event: 'message', message: JSON.stringify(m) }));
  return { ok: true, status: 200, text: async () => lines.concat(['{"event":"keepalive"}', 'garbage']).join('\\n') };
};
const result = await sendViaNtfy({ id: 'I'.repeat(32), payload: { ct: 'x'.repeat(size) }, acks, fetch, sleep: async () => {}, tries: 3 });
console.log(JSON.stringify({ result, calls }));
""" % json.dumps((ROOT / "docs" / "ntfy-client.js").as_uri())
        out = subprocess.run(["node", "--no-warnings", "--input-type=module", "-e", script,
                              json.dumps([acks, polls, message_size])], check=True, capture_output=True, text=True)
        return json.loads(out.stdout)

    def test_posts_uncached_and_takes_the_answer_with_its_ack(self):
        out = self.run_client(["A1"], [[{"ack": "other", "code": 200}], [{"ack": "A1", "code": 200, "length": 5}]])
        self.assertEqual(out["result"], {"status": 200, "body": {"ack": "A1", "code": 200, "length": 5}})
        url, method = out["calls"][0]
        self.assertEqual((url, method), ("https://ntfy.sh/sd" + "I" * 32 + "?cache=no&firebase=no", "POST"))
        self.assertTrue(out["calls"][1][0].endswith("-ack/json?poll=1&since=all"))

    def test_a_forged_success_after_the_real_answer_loses(self):
        out = self.run_client(["A1"], [[{"ack": "A1", "code": 422, "error": "wrong"}, {"ack": "A1", "code": 200}]])
        self.assertEqual(out["result"]["status"], 422, "only the first answer per ack counts")

    def test_a_late_save_of_an_earlier_send_wins_over_already_used(self):
        out = self.run_client(["A1", "A2"], [[{"ack": "A2", "code": 410}, {"ack": "A1", "code": 200, "length": 3}]])
        self.assertEqual(out["result"]["status"], 200)

    def test_no_answer_in_time_and_too_long(self):
        self.assertEqual(self.run_client(["A1"], [[{"ack": "zz", "code": 200}]])["result"]["status"], 0)
        out = self.run_client(["A1"], [[]], message_size=5000)
        self.assertEqual(out["result"]["status"], 413)
        self.assertEqual(out["calls"], [], "nothing is sent when it's too long")


if __name__ == "__main__":
    unittest.main()
