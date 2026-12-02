// The form. Everything about the request comes from the link's #fragment, which
// browsers never send to GitHub: t = tunnel host, r = "ntfy" when there is no
// tunnel, i = request id, n = name, p = required prefix, m = note.
import { sealWithAck } from './seal.js';
import { sendViaNtfy } from './ntfy-client.js';

const $ = (id) => document.getElementById(id);
const q = new URLSearchParams(location.hash.slice(1));
const req = {
  host: q.get('t') || '', relay: q.get('r') || '', id: q.get('i') || '', name: q.get('n') || '',
  prefix: q.get('p') || '', note: q.get('m') || '',
};
const viaNtfy = req.relay === 'ntfy';

function say(text, kind = '') {
  $('status').textContent = text;
  $('status').className = kind;
}

// Straight to the server through the Cloudflare tunnel; it answers the POST.
async function sendViaTunnel(payload) {
  const r = await fetch(`https://${req.host}/r/${req.id}`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
  });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}

async function main() {
  const where = viaNtfy ? req.host === '' : /^[a-z0-9-]+\.trycloudflare\.com$/.test(req.host);
  if (!where || !/^[A-Za-z0-9_-]{32}$/.test(req.id) || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(req.name)) {
    say('This link is incomplete. Ask for a new one.', 'error');
    return;
  }
  $('name').textContent = req.name;
  if (req.note) {
    $('note').textContent = req.note;
    $('note').hidden = false;
  }
  if (req.prefix) $('hint').textContent = `Starts with ${req.prefix}`;

  let key;
  try {
    key = await (await fetch('pubkey.json', { cache: 'no-store' })).json();
  } catch {
    say("Couldn't load the server's key. Reload the page.", 'error');
    return;
  }
  $('kid').textContent = key.kid;
  $('form').hidden = false;
  $('secret').focus();

  $('show').addEventListener('click', () => {
    const hidden = $('secret').type === 'password';
    $('secret').type = hidden ? 'text' : 'password';
    $('show').textContent = hidden ? 'Hide' : 'Show';
  });

  const acks = []; // one per send through ntfy, so a late answer to an earlier send still counts

  $('form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const value = $('secret').value.trim();
    if (!value) return;
    if (req.prefix && !value.startsWith(req.prefix)) {
      say(`That doesn't look right: it should start with ${req.prefix}`, 'error');
      return;
    }
    $('send').disabled = true;
    say('Encrypting and sending…');
    let sealed;
    let ack;
    try {
      ({ sealed, ack } = await sealWithAck(key.key, req.id, req.name, value));
    } catch {
      say("This browser couldn't encrypt it. Try an up-to-date Safari, Chrome or Firefox.", 'error');
      $('send').disabled = false;
      return;
    }
    try {
      const payload = { ...sealed, kid: key.kid }; // never the ack: it proves the server's answer
      let answer;
      if (viaNtfy) {
        acks.push(ack);
        say('Sent. Waiting for the server to confirm…');
        answer = await sendViaNtfy({ id: req.id, payload, acks });
      } else {
        answer = await sendViaTunnel(payload);
      }
      const { status, body } = answer;
      if (status === 200) {
        $('secret').value = '';
        $('form').hidden = true;
        history.replaceState(null, '', location.pathname);
        say(`Saved on the server (${body.length} characters). You can close this page.`, 'ok');
        return;
      }
      if (viaNtfy && status === 410 && acks.length > 1) {
        say('This link was already used or closed, possibly by your earlier try whose answer did not arrive. '
          + 'Ask whoever sent you the link whether it was saved.', 'error');
        return;
      }
      say(body.error || `The server answered ${status}.`, 'error');
    } catch {
      say("Couldn't reach the server. The link may have expired; ask for a new one.", 'error');
    }
    $('send').disabled = false;
  });
}

main();
