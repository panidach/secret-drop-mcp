// The ntfy.sh way in, for when there is no tunnel. The page posts the sealed secret to the
// request's topic without caching, so ntfy hands it to the waiting server and keeps nothing,
// then polls the reply topic for the server's answer. Anyone who knows the request id can
// post to the reply topic, so an answer counts only if it carries one of this page's acks
// (see seal.js), and for each ack only the first answer does: the server's comes first,
// since nobody else can know an ack before the server publishes it.
export const NTFY = 'https://ntfy.sh'; // also in index.html's CSP and ntfy.py
export const NTFY_MAX = 4000; // ntfy.sh turns longer messages into attachments

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// acks: every ack this page has sent for the request, oldest first; the last is this send's.
// Returns { status, body } like the tunnel's POST; status 0 means no answer in time.
export async function sendViaNtfy({ id, payload, acks, fetch = globalThis.fetch, sleep = wait, tries = 15, interval = 2000 }) {
  const message = JSON.stringify(payload);
  if (message.length > NTFY_MAX) {
    return { status: 413, body: { error: "That's too long to send this way (about 2,500 characters at most)." } };
  }
  const topic = `sd${id}`;
  const posted = await fetch(`${NTFY}/${topic}?cache=no&firebase=no`, { method: 'POST', body: message });
  if (!posted.ok) throw new Error(`ntfy answered ${posted.status}`);
  for (let i = 0; i < tries; i += 1) {
    await sleep(interval);
    const r = await fetch(`${NTFY}/${topic}-ack/json?poll=1&since=all`, { cache: 'no-store' }).catch(() => null);
    if (!r || !r.ok) continue;
    const first = new Map(); // ack -> the first answer that carried it
    for (const line of (await r.text()).split('\n')) {
      try {
        const event = JSON.parse(line);
        const answer = event.event === 'message' ? JSON.parse(event.message) : null;
        if (answer && typeof answer.ack === 'string' && acks.includes(answer.ack) && !first.has(answer.ack)) {
          first.set(answer.ack, answer);
        }
      } catch {
        // not an answer from the server
      }
    }
    // An earlier send that was saved after all (its answer came late) wins over this one's "already used".
    const saved = acks.map((a) => first.get(a)).find((a) => a && a.code === 200);
    if (saved) return { status: 200, body: saved };
    const latest = first.get(acks[acks.length - 1]);
    if (latest) return { status: latest.code, body: latest };
  }
  const before = acks.length > 1 ? ' If you sent it already, it may be saved: ask whoever sent you the link to check.' : '';
  return { status: 0, body: { error: `No answer from the server. Reload the page and try again, or ask for a new link.${before}` } };
}
