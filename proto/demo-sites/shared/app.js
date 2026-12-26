// Tiny OIDC auth code + PKCE client, shared by both demo portals. No libraries.
const P = window.PORTAL;
const KC = P.keycloak;
const REDIRECT = location.origin + '/';
const HIGHLIGHT = ['sub', 'preferred_username', 'act', 'scoutid_relation'];
const $ = (s, el = document) => el.querySelector(s);
const esc = (t) => String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
document.documentElement.style.setProperty('--color', P.color);
document.documentElement.style.setProperty('--bg', P.background);

const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const rand = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const decode = (jwt) => JSON.parse(decodeURIComponent(escape(atob(jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))));

async function login(extra = {}) {
  const verifier = rand(48), state = rand(), nonce = rand();
  sessionStorage.setItem('pkce', JSON.stringify({ verifier, state, nonce }));
  const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  const q = new URLSearchParams({
    client_id: P.clientId, redirect_uri: REDIRECT, response_type: 'code', scope: P.scope,
    state, nonce, code_challenge: challenge, code_challenge_method: 'S256', ...extra,
  });
  location.href = `${KC}/auth?${q}`;
}

function logout() {
  const idt = sessionStorage.getItem('id_token');
  const q = new URLSearchParams({ client_id: P.clientId, post_logout_redirect_uri: REDIRECT + '?loggedout=1' });
  if (idt) q.set('id_token_hint', idt);
  sessionStorage.removeItem('id_token'); sessionStorage.removeItem('access_token');
  location.href = `${KC}/logout?${q}`;
}

async function handleCallback(params) {
  const saved = JSON.parse(sessionStorage.getItem('pkce') || '{}');
  if (params.get('state') !== saved.state) return { error: 'state mismatch' };
  if (params.get('error')) return { error: params.get('error') + (params.get('error_description') ? ': ' + params.get('error_description') : '') };
  const res = await fetch(`${KC}/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: params.get('code'), redirect_uri: REDIRECT, client_id: P.clientId, code_verifier: saved.verifier }),
  });
  const tok = await res.json();
  if (!res.ok) return { error: `token endpoint: ${tok.error} ${tok.error_description || ''}` };
  sessionStorage.setItem('id_token', tok.id_token);
  sessionStorage.setItem('access_token', tok.access_token);
  return {};
}

function show(title, jwt) {
  if (!jwt) return `<h2>${title}</h2><p>(ingen)</p>`;
  const claims = decode(jwt);
  const lines = JSON.stringify(claims, null, 2).split('\n');
  // highlight top-level keys of interest (2-space indent = top level)
  const html = lines.map((l) => {
    const m = /^  "([^"]+)":/.exec(l);
    return m && HIGHLIGHT.includes(m[1]) ? `<span class="hl">${esc(l)}</span>` : esc(l);
  }).join('\n');
  return `<h2>${title}</h2><pre>${html}</pre>`;
}

function render(message) {
  const idt = sessionStorage.getItem('id_token'), at = sessionStorage.getItem('access_token');
  const missing = HIGHLIGHT.filter((k) => !(idt && k in decode(idt)) && !(at && k in decode(at)));
  document.body.innerHTML = `
    <header><h1>${P.name}</h1><p>${esc(P.description)} &middot; klient <code>${esc(P.clientId)}</code></p></header>
    <main>
      <p>
        <button id="login">Logga in</button>
        <button id="switch" class="sec">Byt konto</button>
        <button id="silent" class="sec">Kolla tyst</button>
        <button id="logout" class="sec">Logga ut</button>
      </p>
      ${message ? `<div class="msg ${message.error ? 'err' : ''}">${message.error ? 'Fel från Keycloak: <b>' + esc(message.error) + '</b>' : message.text}</div>` : ''}
      <p><small>Markerade claims: ${HIGHLIGHT.join(', ')}${idt || at ? ` &middot; saknas i token: ${missing.join(', ') || 'inga'}` : ''}</small></p>
      ${show('ID-token', idt)}${show('Access-token', at)}
    </main>`;
  $('#login').onclick = () => login();
  $('#switch').onclick = () => login({ prompt: 'select_account' });
  $('#silent').onclick = () => login({ prompt: 'none' });
  $('#logout').onclick = logout;
}

(async () => {
  const params = new URLSearchParams(location.search);
  let message = null;
  if (params.has('code') || params.has('error')) {
    const r = await handleCallback(params);
    history.replaceState(null, '', REDIRECT);
    message = r.error ? { error: r.error } : { text: 'Inloggad.' };
  } else if (document.referrer.includes('/logout') || params.has('loggedout')) {
    message = { text: 'Utloggad.' };
  }
  render(message);
})();
