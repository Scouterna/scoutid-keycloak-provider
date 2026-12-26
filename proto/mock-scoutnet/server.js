// Mock Scoutnet for the ScoutID multi-account prototype. No dependencies.
// Implements the 4 endpoints ScoutnetClient uses, plus an INVENTED link endpoint and demo admin endpoints.
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const { GROUPS, people, GUARDIANS } = require('./fixtures');

const PORT = process.env.PORT || 8080;
const SERVICE_TOKEN = process.env.LINK_SERVICE_TOKEN || 'mock-service-token';
const TOKEN_TTL_MS = 10 * 60 * 1000; // non-persistent tokens

let P = people();
let G = structuredClone(GUARDIANS);
let profileFetches = 0; // calls of /api/get/profile since the last reset: proves what does and does not ask Scoutnet
let linkEnabled = (process.env.LINK_ENDPOINT_ENABLED || 'false') === 'true';
let outage = false; // profile, roles and token refresh answer 503: Scoutnet is down, tokens are not revoked
const tokens = new Map(); // token -> { key, persistent, appId, expires }

const log = (...a) => console.log(new Date().toISOString(), ...a);
const send = (res, code, body, type = 'application/json') => {
  res.writeHead(code, { 'Content-Type': type + '; charset=utf-8' });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
const readBody = (req) => new Promise((ok) => {
  let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { try { ok(b ? JSON.parse(b) : {}); } catch { ok({}); } });
});

// ---- lookup -------------------------------------------------------------------------
// Username can be personnummer (12 digits, 10 digits, with or without dash), email or member no.
// A personnummer matches ONLY the member's own personnummer (D25/D26).
function findByUsername(u) {
  u = String(u || '').trim();
  const digits = u.replace(/-/g, '');
  for (const [key, p] of Object.entries(P)) {
    if (/^\d{12}$/.test(digits) && digits === p.pnr) return key;
    if (/^\d{10}$/.test(digits) && digits === p.pnr.slice(2)) return key;
    if (u.toLowerCase() === p.email.toLowerCase()) return key;
    if (/^\d+$/.test(u) && u.length < 10 && Number(u) === p.memberNo) return key;
  }
  return null;
}

function issueToken(key, appId) {
  const token = crypto.randomBytes(24).toString('hex');
  tokens.set(token, { key, appId: appId || null, persistent: !!appId, expires: Date.now() + TOKEN_TTL_MS });
  return token;
}
function tokenOwner(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  const t = m && tokens.get(m[1]);
  if (!t) return null;
  if (!t.persistent && t.expires < Date.now()) return null;
  return { token: m[1], ...t };
}

// ---- response shapes (see ScoutnetClient + client/dto/*) ------------------------------
const memberSummary = (p) => ({ member_no: p.memberNo, first_name: p.first, last_name: p.last, email: p.email });

function roleSummary(p) {
  const all = { ...p.groupRoles };
  for (const r of Object.values(p.troopRoles)) Object.assign(all, r);
  const out = {};
  for (const [id, key] of Object.entries(all)) out[id] = { role_key: key, role_name: key.replace(/_/g, ' ') };
  return out;
}

function profile(p) {
  const g = GROUPS[p.group];
  const contact = {};
  if (p.scouternaEmail) contact['1'] = { key: 'scouterna-email', value: p.scouternaEmail };
  // NOTE: no personnummer anywhere in here, like the real profile API.
  return {
    member_no: p.memberNo, first_name: p.first, last_name: p.last, email: p.email,
    dob: p.dob, sex: p.sex, language: 'sv', avatar_url: null,
    contact_info: contact,
    memberships: {
      group: {
        [p.group]: {
          is_primary: true,
          group: { name: g.name, group_no: p.group },
          troop: p.troop ? { name: g.troops[p.troop], id: p.troop } : null,
          patrol: null,
          roles: p.groupRoles,
        },
      },
    },
    role_summary: roleSummary(p),
  };
}

function userRoles(p) {
  const empty = () => ({});
  return {
    organisation: empty(), region: empty(), project: empty(), network: empty(), corps: empty(), district: empty(),
    group: Object.keys(p.groupRoles).length ? { [p.group]: p.groupRoles } : {},
    troop: p.troopRoles,
    patrol: {},
  };
}

// ---- INVENTED future link endpoint (does not exist in real Scoutnet) --------------------
// POST /api/ext/link/accounts   Authorization: Bearer <service token>   {"personnummer":"..."}
// -> [{member_no, relation: "self"|"guardian", first_name, last_name, email}]  (name and email: enough to create the member in ScoutID)
function links(pnr) {
  const digits = String(pnr || '').replace(/-/g, '');
  const key = Object.keys(P).find((k) => P[k].pnr === digits || P[k].pnr.slice(2) === digits);
  if (!key) return [];
  const entry = (k, relation) => ({ member_no: P[k].memberNo, relation, first_name: P[k].first, last_name: P[k].last, email: P[k].email });
  const out = [];
  if (P[key].member) out.push(entry(key, 'self'));
  for (const c of G[key] || []) if (P[c].member) out.push(entry(c, 'guardian'));
  return out;
}

// ---- admin --------------------------------------------------------------------------
function state() {
  return {
    linkEndpointEnabled: linkEnabled,
    outage,
    profileFetches,
    people: Object.entries(P).map(([key, p]) => ({
      key, name: `${p.first} ${p.last}`, member: p.member, memberNo: p.memberNo, pnr: p.pnr, email: p.email,
      password: p.password, dob: p.dob, group: GROUPS[p.group].name,
      guardianOf: G[key] || [],
      persistentTokens: [...tokens.values()].filter((t) => t.key === key && t.persistent).length,
    })),
  };
}

async function admin(req, res, path) {
  const body = await readBody(req);
  if (path === '/admin/state') return send(res, 200, state());
  if (req.method !== 'POST') return send(res, 405, { err: 'POST required' });
  let m;
  if ((m = /^\/admin\/make-member\/([\w-]+)$/.exec(path)) && P[m[1]]) { P[m[1]].member = true; log('admin: made member', m[1]); }
  else if ((m = /^\/admin\/revoke-tokens\/([\w-]+)$/.exec(path)) && P[m[1]]) {
    for (const [t, v] of tokens) if (v.key === m[1]) tokens.delete(t);
    log('admin: revoked tokens for', m[1]);
  } else if (path === '/admin/outage') { outage = !!body.enabled; log('admin: outage', outage); }
  else if ((m = /^\/admin\/rename\/([\w-]+)$/.exec(path)) && P[m[1]]) { P[m[1]].first = String(body.first); P[m[1]].last = String(body.last); log('admin: renamed', m[1]); }
  else if (path === '/admin/link-endpoint') { linkEnabled = !!body.enabled; log('admin: link endpoint', linkEnabled); }
  else if ((m = /^\/admin\/remove-guardian\/([\w-]+)\/([\w-]+)$/.exec(path)) && G[m[1]]) { G[m[1]] = G[m[1]].filter((c) => c !== m[2]); log('admin: removed guardian', m[1], m[2]); }
  else if (path === '/admin/reset') { P = people(); G = structuredClone(GUARDIANS); tokens.clear(); outage = false; profileFetches = 0; log('admin: reset'); }
  else return send(res, 404, { err: 'unknown admin action or bad input' });
  send(res, 200, state());
}

// ---- router -------------------------------------------------------------------------
http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  try {
    if (path === '/' || path === '/admin' || path === '/admin/') return send(res, 200, fs.readFileSync(__dirname + '/admin.html', 'utf8'), 'text/html');
    if (path.startsWith('/admin/')) return await admin(req, res, path);

    if (path === '/api/authenticate' && req.method === 'POST') {
      const b = await readBody(req);
      const key = findByUsername(b.username);
      const p = key && P[key];
      if (!p || !p.member || p.password !== b.password) {
        log('authenticate FAIL', b.username);
        return send(res, 401, { err: 'Incorrect login: Invalid username or password' });
      }
      const token = issueToken(key, b.app_id);
      log('authenticate OK', key, b.app_id ? `(persistent, app_id=${b.app_id})` : '(short-lived)');
      return send(res, 200, { token, member: memberSummary(p) });
    }

    if (outage && (path === '/api/refresh_token' || path === '/api/get/profile' || path === '/api/get/user_roles')) return send(res, 503, { err: 'Scoutnet is down' });

    if (path === '/api/refresh_token' && req.method === 'POST') {
      const t = tokenOwner(req);
      if (!t || !t.persistent) return send(res, 401, { err: 'Invalid or revoked token' });
      tokens.delete(t.token);
      const token = issueToken(t.key, t.appId);
      log('refresh OK', t.key);
      return send(res, 200, { token, member: memberSummary(P[t.key]) });
    }

    if (path === '/api/get/profile' || path === '/api/get/user_roles') {
      const t = tokenOwner(req);
      if (!t || !P[t.key].member) return send(res, 401, { err: 'Invalid or expired token' });
      if (path.endsWith('profile')) profileFetches++;
      return send(res, 200, path.endsWith('profile') ? profile(P[t.key]) : userRoles(P[t.key]));
    }

    if (path === '/api/ext/link/accounts' && req.method === 'POST') {
      if (!linkEnabled) return send(res, 404, { err: 'Not found' });
      if (req.headers.authorization !== `Bearer ${SERVICE_TOKEN}`) return send(res, 401, { err: 'Bad service token' });
      const b = await readBody(req);
      return send(res, 200, links(b.personnummer));
    }

    send(res, 404, { err: 'Not found' });
  } catch (e) {
    log('error', e);
    send(res, 500, { err: 'Internal error' });
  }
}).listen(PORT, () => log(`mock-scoutnet on :${PORT}, link endpoint ${linkEnabled ? 'ON' : 'off'}`));
