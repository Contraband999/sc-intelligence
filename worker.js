// SC Intelligence backend. Every rule is enforced here, never in the page:
// the browser only ever receives what the signed-in person is cleared to see.
import { DurableObject } from 'cloudflare:workers';

const VERSION = '1.0.0';
const MIN = 60e3, HOUR = 60 * MIN, DAY = 24 * HOUR;
const SESSION_MS = { personnel: 24 * HOUR, operator: 12 * HOUR, executive: 4 * HOUR };
const FAIL_WINDOW = 15 * MIN, FAILS_PER_IP = 6, FAILS_GLOBAL = 60;
const LOG_KEEP = 90 * DAY, LOG_MAX = 5000, EMAILS_PER_DAY = 100;
const STATUSES = ['planned', 'active', 'completed', 'cancelled'];
// Names only. Access is decided by the clearance level, never by this label.
const LABELS = ['Restricted', 'Confidential', 'Secret', 'Top secret'];
// What each operator level may do, until an executive changes it. Index 0 is level 1.
// reach and missionMax are the highest clearance and mission level they can work with.
const POWERS = {
  reach: [2, 3, 4, 5, 5], missionMax: [2, 3, 4, 5, 5], announcements: [1, 1, 1, 1, 1], missions: [1, 1, 1, 1, 1], editOthers: [0, 0, 0, 1, 1],
  signins: [0, 0, 1, 1, 1], chatNames: [0, 0, 1, 1, 1], chatDelete: [0, 0, 1, 1, 1], maintenance: [0, 0, 0, 1, 1], personnel: [0, 0, 0, 1, 1], addCodes: [0, 0, 0, 0, 1], idle: [15, 15, 15, 15, 15],
};
const NUMERIC = ['reach', 'missionMax', 'idle'];
const IDLE = [0, 2, 5, 10, 15, 30, 60, 120]; // minutes without activity before signing out; 0 is never
const idleOf = (v) => { if (!IDLE.includes(Number(v))) throw new Refused(400, 'Choose one of the listed times.'); return Number(v); };
// What each clearance level may do, until an executive changes it. Index 0 is level 1.
const PERMS = {
  missions: [1, 1, 1, 1, 1], join: [1, 1, 1, 1, 1], participants: [0, 0, 1, 1, 1], announcements: [1, 1, 1, 1, 1],
  chatRead: [1, 1, 1, 1, 1], chatWrite: [1, 1, 1, 1, 1], chatNames: [0, 0, 0, 1, 1], chatDelete: [0, 0, 0, 0, 0], ask: [1, 1, 1, 1, 1], message: [1, 1, 1, 1, 1], idle: [15, 15, 15, 15, 15],
};
const REQUIRED_FROM = 3; // missions at this level and above are compulsory for the people chosen
const ALERTS = {
  personnel_signin: 'Personnel sign in', op_signin: 'Operator signs in', exec_signin: 'Executive signs in', refused: 'Sign-in refused',
  duress: 'Duress code used', device: 'First device needs approval', violation: 'Code used on another device and locked', unlocked: 'Code unlocked or device changed',
  mission: 'Mission published, edited or deleted', join: 'Someone joins, asks to join or leaves a mission', debrief: 'Mission completed or debrief filed', demotion: 'Someone is demoted',
  announcement: 'Announcement published, edited or deleted', ask: 'Private question or reply on an announcement', read: 'Announcement acknowledged', popup: 'Broadcast sent or acknowledged', message: 'Message to executives', chat: 'Main chat message sent or deleted',
  personnel: 'Personnel added, changed or removed', operator: 'Operator added, changed or removed',
  maintenance: 'Maintenance started or ended', lockdown: 'Lockdown started or ended', network: 'Network blocked or unblocked',
  security: 'Permissions, executive code, sessions or email alerts changed',
};
const HOSTING = /vpn|proxy|hosting|datacenter|data center|cloudflare|digitalocean|ovh|hetzner|linode|akamai|vultr|amazon|google cloud|microsoft|m247|datacamp|mullvad|nord|leaseweb|contabo|oracle|tor\b/i;
// The same EmailJS project SC6 uses. These ids are public by design.
const EMAILJS = { service_id: 'service_f7xdfho', template_id: 'template_me3wdpj', user_id: 'mUmPqMu2UV2nOSa4T' };

const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, GET, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type', 'Cache-Control': 'no-store' };
const json = (status, data) => new Response(JSON.stringify(data), { status, headers: { ...CORS, 'Content-Type': 'application/json' } });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const core = env.CORE.get(env.CORE.idFromName('core'));
    if (url.pathname === '/live') return core.fetch(req);
    if (url.pathname !== '/api') return json(200, { name: 'SC Intelligence', version: VERSION });
    if (req.method !== 'POST') return json(405, { error: 'Use POST.' });
    const text = await req.text();
    if (text.length > 40000) return json(413, { error: 'That is too long to send.' });
    let body;
    try { body = JSON.parse(text); } catch { body = null; }
    if (!body || typeof body !== 'object') return json(400, { error: 'The request could not be read.' });
    const cf = req.cf || {};
    const meta = {
      ip: req.headers.get('CF-Connecting-IP') || 'unknown',
      city: cf.city || '', region: cf.region || '', country: cf.country || '',
      lat: cf.latitude || '', lon: cf.longitude || '',
      isp: cf.asOrganization || '', hosting: HOSTING.test(cf.asOrganization || ''),
      device: deviceName(req.headers.get('User-Agent') || ''),
    };
    try {
      const r = await core.call(body, meta);
      return json(r.status, r.data);
    } catch (e) {
      console.error(e);
      return json(500, { error: 'The server hit a problem. Try again.' });
    }
  },
};

function deviceName(ua) {
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad|iPod/.test(ua) ? 'iOS'
    : /Mac OS X/.test(ua) ? 'macOS' : /CrOS/.test(ua) ? 'ChromeOS' : /Linux/.test(ua) ? 'Linux' : 'unknown system';
  const br = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /SamsungBrowser/.test(ua) ? 'Samsung Internet'
    : /Firefox|FxiOS/.test(ua) ? 'Firefox' : /Chrome|CriOS/.test(ua) ? 'Chrome' : /Safari/.test(ua) ? 'Safari' : 'Unknown browser';
  return `${br} on ${os}`;
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
// IPv6 users can rotate freely inside a /64, so count and block by network.
const ipKey = (ip) => {
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const full = ip.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return full.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, '')).join(':') + '::/64';
};

class Refused extends Error {
  constructor(status, error, extra) { super(error); this.status = status; this.data = { error, ...extra }; }
}
const str = (v, max, label) => {
  const s = typeof v === 'string' ? v.trim() : '';
  if (label && !s) throw new Refused(400, `${label} is empty.`);
  if (s.length > max) throw new Refused(400, `${label || 'That text'} is too long (${max} characters at most).`);
  return s;
};
const level = (v) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > 5) throw new Refused(400, 'Choose a clearance level from 1 to 5.');
  return n;
};
const codeOf = (v) => {
  const s = str(v, 64, 'The access code');
  if (s.length < 4) throw new Refused(400, 'Access codes need at least 4 characters.');
  return s;
};

const ALL = ['personnel', 'operator', 'executive'], STAFF = ['operator', 'executive'], EXEC = ['executive'];
// action: [roles, power an operator also needs, permission a clearance level also needs]
const MEMBERS = ['personnel', 'operator'];
const RULES = {
  sync: [ALL], signOut: [ALL], seenMessages: [ALL], sendMessage: [['personnel', 'operator'], null, 'message'],
  joinMission: [['personnel', 'operator'], null, 'missions'], leaveMission: [['personnel', 'operator'], null, 'missions'],
  sendChat: [ALL, null, 'chatWrite'], deleteChat: [ALL, null, 'chatDelete'],
  ackAnnouncement: [['personnel'], null, 'announcements'], askPublisher: [['personnel'], null, 'ask'], answerAsk: [STAFF], seenAsks: [ALL],
  saveMission: [STAFF, 'missions'], deleteMission: [STAFF, 'missions'], decideJoin: [STAFF, 'missions'], saveDebrief: [STAFF, 'missions'],
  saveAnnouncement: [STAFF, 'announcements'], deleteAnnouncement: [STAFF, 'announcements'],
  savePersonnel: [STAFF, 'personnel'], setMaintenance: [STAFF, 'maintenance'], events: [STAFF, 'signins'],
  decideDevice: [EXEC], resetDevices: [EXEC], unlock: [EXEC], demote: [EXEC], setPerms: [EXEC],
  deletePersonnel: [EXEC], saveOperator: [EXEC], deleteOperator: [EXEC], setLockdown: [EXEC], replyMessage: [EXEC],
  sendPopup: [EXEC], deletePopup: [EXEC], ackPopup: [MEMBERS],
  setExecCode: [EXEC], setExecIdle: [EXEC], banIp: [EXEC], unbanIp: [EXEC], endSession: [EXEC],
  saveAlert: [EXEC], deleteAlert: [EXEC], testAlert: [EXEC],
};
const LOG_KIND = { personnel: 'crew', operator: 'ops', executive: 'exec' };

export class Core extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS docs(kind TEXT, id TEXT, data TEXT, PRIMARY KEY(kind,id));
      CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, at INTEGER, data TEXT);
      CREATE INDEX IF NOT EXISTS events_kind ON events(kind,id);
      CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, sid TEXT, role TEXT, uid TEXT, exp INTEGER, data TEXT);
      CREATE TABLE IF NOT EXISTS fails(ip TEXT, at INTEGER);
      CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, thread TEXT, mine INTEGER, body TEXT, at INTEGER, seen INTEGER);
      CREATE TABLE IF NOT EXISTS chat(id INTEGER PRIMARY KEY AUTOINCREMENT, role TEXT, uid TEXT, name TEXT, body TEXT, at INTEGER);
      CREATE TABLE IF NOT EXISTS asks(id INTEGER PRIMARY KEY AUTOINCREMENT, post TEXT, uid TEXT, mine INTEGER, exec INTEGER, body TEXT, at INTEGER, seen INTEGER);
    `);
    if (!this.get('config', 'pepper')) this.put('config', 'pepper', randomHex(32));
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  // ── storage helpers ──
  get(kind, id) { const r = this.sql.exec('SELECT data FROM docs WHERE kind=? AND id=?', kind, id).toArray()[0]; return r ? JSON.parse(r.data) : null; }
  put(kind, id, v) { this.sql.exec('INSERT OR REPLACE INTO docs VALUES(?,?,?)', kind, id, JSON.stringify(v)); return v; }
  del(kind, id) { this.sql.exec('DELETE FROM docs WHERE kind=? AND id=?', kind, id); }
  list(kind) { return this.sql.exec('SELECT id,data FROM docs WHERE kind=?', kind).toArray().map((r) => ({ ...JSON.parse(r.data), id: r.id })); }
  async hash(purpose, text) {
    this.key ||= await crypto.subtle.importKey('raw', new TextEncoder().encode(this.get('config', 'pepper')), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await crypto.subtle.sign('HMAC', this.key, new TextEncoder().encode(purpose + ':' + text)));
  }
  log(kind, data) {
    this.sql.exec('INSERT INTO events(kind,at,data) VALUES(?,?,?)', kind, Date.now(), JSON.stringify(data));
    const id = this.sql.exec('SELECT last_insert_rowid() AS id').one().id;
    if (id % 50 === 0) this.sql.exec('DELETE FROM events WHERE at<? OR id<=?', Date.now() - LOG_KEEP, id - LOG_MAX);
  }
  // Everything anyone does is recorded with who, where and on what device. Only executives can read it all.
  act(me, meta, alertKey, action, detail = '') {
    this.log(LOG_KIND[me.role], { role: me.role, who: me.name, action, detail, ...meta });
    this.alert(alertKey, me, `${action}${detail ? `: ${detail}` : ''}`, meta);
  }
  perms() { return { ...PERMS, ...this.get('config', 'perms') }; }
  powers() { return { ...POWERS, ...this.get('config', 'powers') }; }
  // An operator's level decides, plus anything an executive switched on for them personally.
  power(me, p) { return me.role === 'executive' ? (NUMERIC.includes(p) ? 5 : 1) : me.role === 'operator' ? this.powers()[p][me.user.level - 1] || (me.user.extra?.includes(p) ? 1 : 0) : 0; }
  // Personnel follow their clearance level's permissions; operators follow their operator level's powers.
  may(me, perm) {
    if (me.role === 'executive') return true;
    if (me.role === 'operator') return ['chatNames', 'chatDelete'].includes(perm) ? !!this.power(me, perm) : true;
    return !!this.perms()[perm][me.user.clearance - 1];
  }
  idleFor(me) {
    return me.role === 'executive' ? this.get('config', 'execIdle') ?? 15 : (me.role === 'operator' ? this.powers().idle[me.user.level - 1] : this.perms().idle[me.user.clearance - 1]);
  }
  timed(key) {
    const v = this.get('config', key);
    return v && v.on && (!v.until || v.until > Date.now()) ? v : null;
  }
  ping(roles = ALL) {
    for (const ws of this.ctx.getWebSockets()) {
      if (roles.includes(ws.deserializeAttachment()?.role)) { try { ws.send('changed'); } catch { /* closing */ } }
    }
  }
  endSessions(role, uid) { this.sql.exec('DELETE FROM sessions WHERE role=? AND uid=?', role, uid); }

  // ── email alerts ──
  // who: {role, uid, name}. A rule limited to certain people never fires for someone unidentified.
  alert(key, who, text, meta) {
    if (!ALERTS[key]) return;
    const actor = who?.uid ? `${who.role}:${who.uid}` : '';
    for (const rule of this.list('alert')) {
      if (rule.paused || !rule.actions.includes(key)) continue;
      if (rule.people.length && !rule.people.includes(actor)) continue;
      const lines = [text, '', `Who: ${who?.name || 'Unknown'}${who?.role ? ` (${who.role})` : ''}`, `Time: ${new Date().toUTCString()}`];
      if (meta) {
        lines.push(`IP address: ${meta.ip}`, `Location: ${[meta.city, meta.region, meta.country].filter(Boolean).join(', ') || 'Unknown'} (approximate)`,
          `Internet provider: ${meta.isp || 'Unknown'}${meta.hosting ? ' (possible VPN or proxy)' : ''}`, `Device: ${meta.device}`);
      }
      this.ctx.waitUntil(this.email(rule, `SC Intelligence: ${ALERTS[key]}${who?.name ? ` (${who.name})` : ''}`, lines.join('\n')));
    }
  }
  async email(rule, subject, message) {
    const day = new Date().toISOString().slice(0, 10), used = this.get('config', 'emails');
    const count = used?.day === day ? used.n : 0;
    let result = 'Sent';
    if (count >= EMAILS_PER_DAY) result = `Not sent: the daily limit of ${EMAILS_PER_DAY} emails was reached`;
    else {
      this.put('config', 'emails', { day, n: count + 1 });
      try {
        const r = await fetch(this.env.EMAIL_URL || 'https://api.emailjs.com/api/v1.0/email/send', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ...EMAILJS, ...(this.env.EMAILJS_PRIVATE_KEY ? { accessToken: this.env.EMAILJS_PRIVATE_KEY } : {}), template_params: { to_email: rule.email, subject, message } }),
        });
        if (!r.ok) result = `Not sent: ${(await r.text()).slice(0, 160) || `EmailJS error ${r.status}`}`;
      } catch { result = 'Not sent: EmailJS could not be reached'; }
    }
    const { id, ...now } = { ...this.get('alert', rule.id), id: rule.id };
    if (now.email) { this.put('alert', id, { ...now, last: { at: Date.now(), result } }); this.ping(EXEC); }
    return result;
  }

  // ── live channel: only says "something changed"; the page then asks for what it may see ──
  async fetch(req) {
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('Expected a WebSocket', { status: 426 });
    const token = (req.headers.get('Sec-WebSocket-Protocol') || '').split(',')[1]?.trim() || '';
    const s = this.session(await this.hash('session', token));
    if (!s) return new Response('Signed out', { status: 401 });
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ role: s.role, sid: s.sid });
    this.ping(EXEC);
    return new Response(null, { status: 101, webSocket: client, headers: { 'Sec-WebSocket-Protocol': 'sci' } });
  }
  webSocketMessage() {}
  webSocketClose(ws, code) { try { ws.close(code === 1005 || code === 1006 ? 1000 : code); } catch { /* closed */ } this.ping(EXEC); }

  session(hash) {
    const s = this.sql.exec('SELECT * FROM sessions WHERE hash=?', hash).toArray()[0];
    if (!s || s.exp < Date.now()) return null;
    if (s.role === 'executive') return { ...s, name: 'Executive' };
    const u = this.get(s.role, s.uid);
    const duress = !!JSON.parse(s.data).duress;
    return u && !u.disabled && (duress || !u.locked) ? { ...s, name: u.name, user: u, duress } : null;
  }

  async call(body, meta) {
    try {
      const action = String(body.action || '');
      if (action === 'status') return { status: 200, data: this.status() };
      if (action === 'signIn') return { status: 200, data: await this.signIn(body, meta) };
      if (!Object.hasOwn(RULES, action)) throw new Refused(400, 'Unknown action.');
      const hash = await this.hash('session', String(body.token || ''));
      // Hash codes before checking anything, so no check is stale by the time it is used.
      const codeHash = typeof body.code === 'string' && body.code.trim() ? await this.hash('code', codeOf(body.code)) : null;
      const duressHash = typeof body.duress === 'string' && body.duress.trim() ? await this.hash('code', codeOf(body.duress)) : null;
      const builtIn = this.env.EXEC_CODE ? await this.hash('code', this.env.EXEC_CODE.trim()) : null;
      const me = this.session(hash);
      if (!me) throw new Refused(401, 'Your session has ended. Sign in again.');
      // The page signs out by itself; this covers closed tabs and anyone tampering with the page.
      const idle = this.idleFor(me), info = JSON.parse(me.data), now = Date.now();
      if (idle && now - (info.active || info.at) > (idle + 2) * MIN) { this.sql.exec('DELETE FROM sessions WHERE hash=?', hash); throw new Refused(401, 'You were signed out because nothing happened for a while.'); }
      if ((action !== 'sync' && action !== 'seenMessages' && action !== 'seenAsks' || body.active) && now - (info.active || 0) > 20e3) this.sql.exec('UPDATE sessions SET data=? WHERE hash=?', JSON.stringify({ ...info, active: now }), hash);
      if (me.role !== 'executive') this.gateOpen(me.role, meta);
      const [roles, power, perm] = RULES[action];
      if (!roles.includes(me.role)) throw new Refused(403, 'Your role cannot do that.');
      // A duress session looks ordinary, but it only reads level 1 and can change nothing.
      if (me.duress && !['sync', 'signOut', 'seenMessages'].includes(action)) throw new Refused(503, 'The server is busy. Try again in a moment.');
      if (power && !this.power(me, power)) throw new Refused(403, 'Your operator level does not allow that.');
      if (perm && !this.may(me, perm)) throw new Refused(403, 'Your clearance level does not allow that.');
      const data = await this['do_' + action](me, body, meta, { codeHash, duressHash, builtIn, hash });
      return { status: 200, data: data || { ok: true } };
    } catch (e) {
      if (e instanceof Refused) return { status: e.status, data: e.data };
      throw e;
    }
  }

  status() {
    const pick = (v) => (v ? { reason: v.reason, until: v.until || null } : null);
    return { version: VERSION, lockdown: pick(this.timed('lockdown')), maintenance: pick(this.timed('maintenance')) };
  }
  gateOpen(role, meta) {
    if (this.get('ban', ipKey(meta.ip))) throw new Refused(403, 'This network has been blocked by an executive.');
    const closed = this.timed('lockdown') ? 'The system is locked down.' : role === 'personnel' && this.timed('maintenance') ? 'The system is under maintenance.' : '';
    if (closed) throw new Refused(423, closed, this.status());
  }

  async signIn(body, meta) {
    const role = ALL.includes(body.role) ? body.role : null;
    if (!role) throw new Refused(400, 'Choose an entrance.');
    const codeHash = await this.hash('code', str(body.code, 64, 'The access code'));
    const builtIn = this.env.EXEC_CODE ? await this.hash('code', this.env.EXEC_CODE.trim()) : null;
    const device = await this.hash('device', str(body.device, 100, 'The device id'));
    const token = randomHex(32), tokenHash = await this.hash('session', token);
    // Nothing below awaits, so parallel guesses cannot slip past the attempt limit.
    const now = Date.now(), net = ipKey(meta.ip), known = this.get('known', role + ':' + device);
    let user = null, name = '', duress = false;
    const record = (result) => {
      this.log('signin', { role, who: name, result, ...meta, newDevice: !known });
      const who = { role, uid: user?.id, name };
      if (result === 'granted') this.alert({ operator: 'op_signin', personnel: 'personnel_signin', executive: 'exec_signin' }[role], who, `${name} signed in${known ? '' : ' from a device not seen before'}`, meta);
      else if (result === 'waiting for approval') this.alert('device', who, `${name} signed in for the first time. Approve the device to let them in`, meta);
      else if (result === 'duress code') this.alert('duress', who, `${name} signed in with their DURESS CODE and may be under pressure. Their real code is now locked, and the screen they opened only shows level 1 content`, meta);
      else if (result === 'locked: another device') this.alert('violation', who, `${name}'s code was used on a device that is not theirs. The code is now locked until you unlock it`, meta);
      else {
        // One email per network per window, so guessing cannot flood the inbox.
        const last = this.get('mailed', net);
        if (!last || now - last > FAIL_WINDOW) { this.put('mailed', net, now); this.alert('refused', who, `A ${role} sign-in was refused: ${result}`, meta); }
      }
      this.ping(STAFF);
    };
    if (role !== 'executive' && this.get('ban', net)) { record('blocked network'); this.gateOpen(role, meta); }

    this.sql.exec('DELETE FROM fails WHERE at<?', now - FAIL_WINDOW);
    const mine = this.sql.exec('SELECT COUNT(*) n, MIN(at) first FROM fails WHERE ip=?', net).one();
    const everyone = this.sql.exec('SELECT COUNT(*) n FROM fails').one().n;
    if (mine.n >= FAILS_PER_IP) throw new Refused(429, `Too many wrong codes. Try again in ${Math.max(1, Math.ceil((mine.first + FAIL_WINDOW - now) / MIN))} min.`);
    if (everyone >= FAILS_GLOBAL && !known) throw new Refused(429, 'Sign-in is paused for new devices after many wrong codes. Try again in 15 min.');

    if (role === 'executive') {
      const expected = this.get('config', 'execHash') || builtIn;
      if (!expected) throw new Refused(503, 'The executive code has not been set up yet. Add the EXEC_CODE secret and deploy again.');
      if (codeHash === expected) { user = { id: 'executive' }; name = 'Executive'; }
    } else {
      user = this.list(role).find((u) => u.hash === codeHash || (u.duress && u.duress === codeHash)) || null;
      duress = !!user && user.hash !== codeHash;
      name = user?.name || '';
    }
    if (!user || user.disabled) {
      this.sql.exec('INSERT INTO fails VALUES(?,?)', net, now);
      record(user ? 'disabled code' : 'wrong code');
      throw new Refused(401, 'That code was not accepted.');
    }
    if (role !== 'executive') {
      try { this.gateOpen(role, meta); } catch (e) { record('system closed'); throw e; }
      const { id, ...data } = user;
      if (duress) {
        data.locked = { at: now, duress: true, device: meta.device, ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', ') };
        this.put(role, id, data);
        this.endSessions(role, id);
      } else if (data.locked?.duress) {
        record('code is locked');
        throw new Refused(403, 'This code is locked. An executive has to unlock it.');
      } else if (data.bind) {
        // One code, one device. The first device waits for approval; after that any other device locks the code.
        const bound = data.devices.find((d) => d.ok), found = data.devices.find((d) => d.key === device);
        if (data.locked) {
          if (!data.locked.seen?.includes(device)) { data.locked.seen = [...(data.locked.seen || []), device].slice(-20); this.put(role, id, data); record('code is locked'); }
          throw new Refused(403, 'This code is locked because it was used on another device. An executive has to unlock it.');
        }
        if (bound && bound.key !== device) {
          data.locked = { at: now, device: meta.device, ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', '), seen: [device] };
          this.put(role, id, data);
          this.endSessions(role, id);
          record('locked: another device');
          this.ping();
          throw new Refused(403, 'This code belongs to another device, so it is now locked. An executive has to unlock it.');
        }
        if (!bound) {
          if (!found) {
            const entry = { key: device, name: meta.device, ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', '), at: now, ok: false };
            data.devices = [...data.devices.slice(-4), entry];
            this.put(role, id, data);
            record('waiting for approval');
          }
          throw new Refused(403, 'This device needs to be approved before it can open SC Intelligence.', { pending: true });
        }
      }
      this.put(role, id, { ...data, lastSeen: now });
    }
    const sid = randomHex(6);
    this.sql.exec('DELETE FROM sessions WHERE exp<?', now);
    this.sql.exec('INSERT INTO sessions VALUES(?,?,?,?,?,?)', tokenHash, sid, role, user.id, now + SESSION_MS[role],
      JSON.stringify({ at: now, ip: meta.ip, device: meta.device, city: meta.city, country: meta.country, duress }));
    record(duress ? 'duress code' : 'granted');
    if (!duress) this.put('known', role + ':' + device, { at: now });
    return { token, role, name, clearance: role === 'personnel' ? user.clearance : user.level || 5 };
  }

  // ── what each role may see ──
  do_sync(me) {
    const top = me.role === 'personnel' ? me.user.clearance : this.power(me, 'reach');
    const exec = me.role === 'executive', seen = me.duress ? 1 : top;
    const can = (p) => exec || !!this.power(me, p);
    const people = this.list('personnel'), operators = this.list('operator'), perms = this.perms();
    // Only executives ever learn who is behind an undisclosed post.
    const visible = (kind) => this.list(kind).filter((d) => d.clearance <= seen || (me.role === 'operator' && !me.duress && (d.byId === me.uid || d.reqOperators?.includes(me.uid)))).map(({ by, byId, ...d }) => ({
      ...d, by: d.disclose ? by : 'Unknown operator', ...(exec ? { realBy: by } : {}),
      ...(me.role === 'personnel' ? {} : { editable: !me.duress && (exec || byId === me.uid || (can('editOthers') && d.clearance <= top)), own: !me.duress && byId === me.uid }),
    }));
    const out = {
      ...this.status(), me: { role: me.role, name: me.name, clearance: top, level: me.user?.level, idle: this.idleFor(me), powers: Object.fromEntries(Object.keys(POWERS).map((p) => [p, this.power(me, p)])), can: Object.fromEntries(Object.keys(PERMS).map((p) => [p, this.may(me, p)])) },
      missions: this.may(me, 'missions') ? visible('mission').map((m) => this.missionView(me, m, people, operators)).sort((a, b) => b.updated - a.updated) : [],
      announcements: this.may(me, 'announcements') ? visible('announcement').map((a) => this.askView(me, a, people)).sort((a, b) => b.pinned - a.pinned || b.at - a.at) : [],
      chat: this.may(me, 'chatRead') && !me.duress ? this.chatView(me) : [],
    };
    // Same menu as always, with nothing real behind it.
    if (me.duress) return { ...out, ...(can('missions') ? { operatorNames: [] } : {}), ...(can('personnel') ? { personnel: [] } : {}), messages: [], unread: 0 };
    if (can('missions')) out.operatorNames = operators.map((o) => ({ id: o.id, name: o.name, level: o.level }));
    const byName = (a, b) => a.name.localeCompare(b.name), noHash = ({ hash, duress, ...p }) => ({ ...p, hasDuress: !!duress });
    // Operators manage people without seeing where they sign in from or why a code is locked.
    if (can('personnel')) out.personnel = people.map(exec ? noHash : (p) => ({ id: p.id, name: p.name, clearance: p.clearance, disabled: p.disabled, bind: p.bind, lastSeen: p.lastSeen, locked: p.locked ? true : undefined, devices: p.devices.filter((d) => d.ok).map((d) => ({ ok: true, name: d.name })) })).sort(byName);
    if (!exec) {
      out.popups = this.list('popup').filter((p) => this.popupFor(p, me.role, me.user, me.uid) && !(this.get('reads', p.id) || {})[`${me.role}:${me.uid}`]).sort((a, b) => a.at - b.at).map((p) => ({ id: p.id, title: p.title, body: p.body, emergency: p.emergency, at: p.at }));
      out.messages = this.thread(me.role + ':' + me.uid);
      out.unread = out.messages.filter((m) => !m.mine && !m.seen).length;
      return out;
    }
    const online = new Set(this.ctx.getWebSockets().map((w) => w.deserializeAttachment()?.sid));
    out.operators = operators.map(noHash).sort(byName);
    out.sessions = this.sql.exec('SELECT * FROM sessions WHERE exp>? ORDER BY exp DESC', Date.now()).toArray().map((s) => ({
      sid: s.sid, role: s.role, name: s.role === 'executive' ? 'Executive' : this.get(s.role, s.uid)?.name || 'Removed', online: online.has(s.sid), mine: s.sid === me.sid, ...JSON.parse(s.data),
    }));
    out.threads = this.sql.exec('SELECT thread, MAX(id) last, SUM(CASE WHEN mine=1 AND seen=0 THEN 1 ELSE 0 END) unread FROM msgs GROUP BY thread ORDER BY last DESC').toArray().map((t) => {
      const [role, id] = t.thread.split(':'), u = this.get(role, id);
      return { id: t.thread, role, name: u?.name || 'Removed account', clearance: u?.clearance, gone: !u, unread: t.unread, messages: this.thread(t.thread) };
    });
    out.unread = out.threads.reduce((n, t) => n + t.unread, 0);
    out.bans = this.list('ban').sort((a, b) => b.at - a.at);
    out.alerts = this.list('alert').sort((a, b) => a.at - b.at);
    out.alertTypes = ALERTS;
    out.perms = perms;
    out.powers = this.powers();
    out.recent = this.sql.exec('SELECT * FROM events ORDER BY id DESC LIMIT 12').toArray().map((e) => ({ ...JSON.parse(e.data), id: e.id, at: e.at, kind: e.kind }));
    const everyone = [...people.map((u) => ['personnel', u]), ...operators.map((u) => ['operator', u])];
    out.popups = this.list('popup').sort((a, b) => b.at - a.at).map((p) => {
      const reads = this.get('reads', p.id) || {}, to = everyone.filter(([role, u]) => !u.disabled && this.popupFor(p, role, u, u.id));
      return { ...p, readBy: to.filter(([role, u]) => reads[`${role}:${u.id}`]).map(([, u]) => u.name), notRead: to.filter(([role, u]) => !reads[`${role}:${u.id}`]).map(([, u]) => u.name) };
    });
    out.customCode = !!this.get('config', 'execHash');
    return out;
  }
  popupFor(p, role, u, uid) {
    if (u.at > p.at) return false; // they joined after it was sent
    return p.to === 'all' || p.to === role || (p.to === 'some' && p.people.includes(`${role}:${uid}`));
  }
  mustJoin(m, role, id, clearance) {
    return m.level >= REQUIRED_FROM && (role === 'operator' ? m.reqOperators.includes(id) : m.reqLevels.includes(clearance));
  }
  missionView(me, m, people, operators) {
    const joins = this.get('join', m.id) || {}, mine = joins[`${me.role}:${me.uid}`];
    const { reqOperators, demoted, debrief, ...out } = m;
    if (debrief && (m.editable || debrief.clearance <= (me.duress ? 1 : me.role === 'personnel' ? me.user.clearance : this.power(me, 'reach')))) out.debrief = debrief;
    if (me.role !== 'executive') Object.assign(out, { must: this.mustJoin(m, me.role, me.uid, me.user.clearance), joined: mine?.state || null });
    const going = Object.entries(joins).filter(([key]) => this.get(...key.split(':')));
    if (m.editable) {
      // The publisher gets who they are and what they wrote; where they signed from is for executives.
      out.reqOperators = reqOperators;
      out.roster = going.map(([key, { ip, place, device, ...j }]) => { const u = this.get(...key.split(':')); return { ...j, key, role: key.split(':')[0], name: u.name, clearance: u.clearance, level: u.level, ...(me.role === 'executive' ? { ip, place, device } : {}) }; });
      const absent = (role, list) => list.filter((u) => !u.disabled && (role === 'operator' || u.clearance >= m.clearance) && this.mustJoin(m, role, u.id, u.clearance) && joins[`${role}:${u.id}`]?.state !== 'joined')
        .map((u) => ({ key: `${role}:${u.id}`, role, name: u.name, clearance: u.clearance, level: u.level, demoted: !!demoted?.includes(`${role}:${u.id}`) }));
      out.missing = [...absent('personnel', people), ...absent('operator', operators)];
      // Someone demoted below the mission can no longer be expected to see it, but the record stays.
      for (const key of demoted || []) { const u = this.get(...key.split(':')); if (u && !out.missing.some((x) => x.key === key)) out.missing.push({ key, role: key.split(':')[0], name: u.name, clearance: u.clearance, level: u.level, demoted: true }); }
    } else if (this.may(me, 'participants') && !me.duress) out.going = going.filter(([, j]) => j.state === 'joined').map(([key]) => this.get(...key.split(':')).name);
    return out;
  }
  // Questions and read receipts: each person sees only their own; the publisher and executives see all of them.
  askView(me, a, people) {
    if (me.duress) return me.role === 'personnel' ? { ...a, asks: [], acked: true } : a;
    const reads = this.get('reads', a.id) || {};
    const line = (m) => ({ id: m.id, body: m.body, at: m.at, seen: !!m.seen, mine: !!m.mine, from: m.mine ? null : m.exec ? 'Executive' : a.by });
    if (me.role === 'personnel') return { ...a, acked: !!reads[me.uid], asks: this.sql.exec('SELECT * FROM asks WHERE post=? AND uid=? ORDER BY id', a.id, me.uid).toArray().map(line) };
    if (!a.own && me.role !== 'executive') return a;
    const threads = {}, audience = people.filter((p) => !p.disabled && p.clearance >= a.clearance);
    for (const m of this.sql.exec('SELECT * FROM asks WHERE post=? ORDER BY id', a.id).toArray()) (threads[m.uid] ||= []).push(line(m));
    return { ...a, readBy: audience.filter((p) => reads[p.id]).map((p) => p.name), notRead: audience.filter((p) => !reads[p.id]).map((p) => p.name),
      threads: Object.entries(threads).map(([uid, messages]) => { const u = this.get('personnel', uid); return { uid, name: u?.name || 'Removed account', clearance: u?.clearance, gone: !u, messages }; }) };
  }
  chatView(me) {
    const names = this.may(me, 'chatNames'), del = this.may(me, 'chatDelete');
    return this.sql.exec('SELECT * FROM chat ORDER BY id DESC LIMIT 200').toArray().reverse().map((c) => {
      const mine = c.role === me.role && c.uid === me.uid, u = c.role === 'executive' ? null : this.get(c.role, c.uid);
      return { id: c.id, at: c.at, body: c.body, mine, from: c.role === 'executive' ? 'Executive' : names ? u?.name || c.name : 'Anonymous', ...(names && c.role !== 'executive' ? { role: c.role, clearance: u?.clearance } : {}), ...(del ? { canDelete: true } : {}) };
    });
  }
  thread(id) {
    return this.sql.exec('SELECT id,mine,body,at,seen FROM msgs WHERE thread=? ORDER BY id DESC LIMIT 200', id).toArray().reverse().map((m) => ({ ...m, mine: !!m.mine, seen: !!m.seen }));
  }
  do_events(me, b) {
    // Operators can only review personnel sign-ins. Everything else is for executives.
    const exec = me.role === 'executive', kind = ['all', 'signin', 'ops', 'exec', 'crew'].includes(b.kind) ? b.kind : 'signin';
    if (!exec && kind !== 'signin') throw new Refused(403, 'Only executives can open that log.');
    const role = exec ? (ALL.includes(b.role) ? b.role : null) : 'personnel';
    const where = ['id<?'], args = [Number(b.before) || Number.MAX_SAFE_INTEGER];
    if (kind !== 'all') { where.push('kind=?'); args.push(kind); }
    if (role) { where.push("json_extract(data,'$.role')=?"); args.push(role); }
    const rows = this.sql.exec(`SELECT * FROM events WHERE ${where.join(' AND ')} ORDER BY id DESC LIMIT 101`, ...args).toArray();
    return { more: rows.length > 100, events: rows.slice(0, 100).map((r) => {
      const e = { ...JSON.parse(r.data), id: r.id, at: r.at, kind: r.kind };
      // A duress sign-in looks ordinary to everyone except executives.
      return !exec && e.result === 'duress code' ? { ...e, result: 'granted' } : e;
    }) };
  }

  // ── everyone ──
  do_signOut(me, b, meta, { hash }) { this.sql.exec('DELETE FROM sessions WHERE hash=?', hash); this.act(me, meta, null, 'Signed out'); this.ping(EXEC); }
  openMission(me, id) {
    const m = this.get('mission', String(id));
    if (!m || (me.role === 'personnel' && m.clearance > me.user.clearance) || (me.role === 'operator' && m.clearance > this.power(me, 'reach') && m.byId !== me.uid && !m.reqOperators.includes(me.uid))) throw new Refused(404, 'That mission is not available.');
    if (!['planned', 'active'].includes(m.status)) throw new Refused(400, 'That mission is already finished.');
    return m;
  }
  do_joinMission(me, b, meta) {
    const m = this.openMission(me, b.id), must = this.mustJoin(m, me.role, me.uid, me.user.clearance), key = `${me.role}:${me.uid}`;
    if (!must && !this.may(me, 'join')) throw new Refused(403, 'Your clearance level does not allow that.');
    const joins = this.get('join', String(b.id)) || {};
    if (joins[key] && joins[key].state !== 'declined') throw new Refused(409, 'You already answered this mission.');
    if (joins[key] && !must) throw new Refused(403, 'Your request was declined.');
    joins[key] = { state: must ? 'joined' : 'requested', note: str(b.note, 500), at: Date.now(), ip: meta.ip, place: [meta.city, meta.country].filter(Boolean).join(', '), device: meta.device };
    this.put('join', String(b.id), joins);
    this.act(me, meta, 'join', must ? 'Joined a required mission' : 'Asked to join a mission', m.title + (joins[key].note ? `. Note: ${joins[key].note}` : ''));
    this.ping();
  }
  do_leaveMission(me, b, meta) {
    const m = this.openMission(me, b.id), key = `${me.role}:${me.uid}`, joins = this.get('join', String(b.id)) || {};
    if (!joins[key] || joins[key].state === 'declined') return;
    if (this.mustJoin(m, me.role, me.uid, me.user.clearance)) throw new Refused(403, 'This mission is required, so you cannot leave it.');
    delete joins[key];
    this.put('join', String(b.id), joins);
    this.act(me, meta, 'join', 'Left a mission', m.title);
    this.ping();
  }
  do_decideJoin(me, b, meta) {
    const m = this.owned(me, 'mission', b.id), joins = this.get('join', String(b.id)) || {}, j = Object.hasOwn(joins, String(b.key)) ? joins[b.key] : null;
    if (!j) throw new Refused(404, 'That request is no longer there.');
    j.state = b.accept ? 'joined' : 'declined';
    this.put('join', String(b.id), joins);
    this.act(me, meta, 'join', b.accept ? 'Mission request accepted' : 'Mission request declined', `${this.get(...b.key.split(':'))?.name || 'Removed account'}, ${m.title}`);
    this.ping();
  }
  do_saveDebrief(me, b, meta) {
    const m = this.owned(me, 'mission', b.id), now = Date.now(), see = level(b.clearance), reach = this.power(me, 'reach');
    if (see > reach) throw new Refused(403, `Your operator level can only file up to clearance ${reach}.`);
    const outcome = ['Success', 'Partial success', 'Failed'].includes(b.outcome) ? b.outcome : 'Success';
    this.put('mission', String(b.id), { ...m, status: m.status === 'cancelled' ? 'cancelled' : 'completed', updated: now, debrief: { outcome, body: str(b.body, 8000, 'The report'), clearance: see, at: now } });
    this.act(me, meta, 'debrief', m.debrief ? 'Debrief edited' : 'Mission completed, debrief filed', `${m.title}: ${outcome} (clearance ${see})`);
    this.ping();
  }
  do_demote(me, b, meta) {
    const key = String(b.key), [role, uid] = key.split(':'), m = this.get('mission', String(b.id));
    const u = ['personnel', 'operator'].includes(role) ? this.get(role, uid || '') : null, f = role === 'operator' ? 'level' : 'clearance';
    if (!m || !u) throw new Refused(404, 'That person or mission no longer exists.');
    if (m.demoted?.includes(key)) throw new Refused(409, 'They were already demoted for this mission.');
    if (!this.mustJoin(m, role, uid, u.clearance) || (this.get('join', String(b.id)) || {})[key]?.state === 'joined') throw new Refused(400, 'That person was not required to join, or already did.');
    if (u[f] === 1) throw new Refused(400, `${u.name} is already at level 1.`);
    const from = u[f];
    u[f] = Math.max(1, from - (m.demote || 1));
    this.put(role, uid, u);
    this.put('mission', String(b.id), { ...m, demoted: [...(m.demoted || []), key] });
    this.act(me, meta, 'demotion', `${role === 'operator' ? 'Operator' : 'Personnel'} demoted`, `${u.name}, level ${from} to ${u[f]}, for missing ${m.title}`);
    this.ping();
  }
  do_sendChat(me, b, meta) {
    const body = str(b.body, 1000, 'The message');
    if (!this.may(me, 'chatRead')) throw new Refused(403, 'Your clearance level does not allow that.');
    if (this.sql.exec('SELECT COUNT(*) n FROM chat WHERE role=? AND uid=? AND at>?', me.role, me.uid, Date.now() - MIN).one().n >= 20) throw new Refused(429, 'You are sending messages too quickly. Wait a minute.');
    this.sql.exec('INSERT INTO chat(role,uid,name,body,at) VALUES(?,?,?,?,?)', me.role, me.uid, me.name, body, Date.now());
    this.sql.exec('DELETE FROM chat WHERE id<=(SELECT MAX(id) FROM chat)-2000');
    this.act(me, meta, 'chat', 'Wrote in main chat', body);
    this.ping();
  }
  do_deleteChat(me, b, meta) {
    const c = this.sql.exec('SELECT * FROM chat WHERE id=?', Number(b.id) || 0).toArray()[0];
    if (!c) return;
    this.sql.exec('DELETE FROM chat WHERE id=?', c.id);
    this.act(me, meta, 'chat', 'Deleted a main chat message', `${c.name}: ${c.body}`);
    this.ping();
  }
  announcementFor(me, id) {
    const a = this.get('announcement', String(id));
    if (!a || a.clearance > me.user.clearance || !this.may(me, 'announcements')) throw new Refused(404, 'That announcement is not available.');
    return a;
  }
  do_ackAnnouncement(me, b, meta) {
    const a = this.announcementFor(me, b.id), reads = this.get('reads', String(b.id)) || {};
    if (reads[me.uid]) return;
    this.put('reads', String(b.id), { ...reads, [me.uid]: Date.now() });
    this.act(me, meta, 'read', 'Acknowledged an announcement', a.title);
    this.ping();
  }
  do_askPublisher(me, b, meta) {
    const a = this.announcementFor(me, b.id), body = str(b.body, 1000, 'The message');
    if (this.sql.exec('SELECT COUNT(*) n FROM asks WHERE uid=? AND mine=1 AND at>?', me.uid, Date.now() - MIN).one().n >= 10) throw new Refused(429, 'You are sending messages too quickly. Wait a minute.');
    this.sql.exec('INSERT INTO asks(post,uid,mine,exec,body,at,seen) VALUES(?,?,1,0,?,?,0)', String(b.id), me.uid, body, Date.now());
    this.act(me, meta, 'ask', `Asked about "${a.title}"`, body);
    this.ping();
  }
  do_answerAsk(me, b, meta) {
    const a = this.get('announcement', String(b.id)), u = this.get('personnel', String(b.uid)), body = str(b.body, 1000, 'The message');
    if (!a || (me.role !== 'executive' && a.byId !== me.uid)) throw new Refused(403, 'Only the person who posted this can answer.');
    if (!u || !this.sql.exec('SELECT COUNT(*) n FROM asks WHERE post=? AND uid=?', String(b.id), String(b.uid)).one().n) throw new Refused(404, 'That question no longer exists.');
    this.sql.exec('INSERT INTO asks(post,uid,mine,exec,body,at,seen) VALUES(?,?,0,?,?,?,0)', String(b.id), String(b.uid), a.byId === me.uid ? 0 : 1, body, Date.now());
    this.act(me, meta, 'ask', `Answered ${u.name} about "${a.title}"`, body);
    this.ping();
  }
  do_seenAsks(me, b) {
    const a = this.get('announcement', String(b.id)), mine = me.role === 'personnel';
    if (!a || me.duress || (!mine && a.byId !== me.uid)) return; // executives reading along do not clear the publisher's unread mark
    const where = mine ? 'post=? AND mine=0 AND seen=0 AND uid=?' : 'post=? AND mine=1 AND seen=0', args = mine ? [String(b.id), me.uid] : [String(b.id)];
    if (!this.sql.exec(`SELECT COUNT(*) n FROM asks WHERE ${where}`, ...args).one().n) return;
    this.sql.exec(`UPDATE asks SET seen=1 WHERE ${where}`, ...args);
    this.ping();
  }
  do_sendMessage(me, b, meta) {
    const body = str(b.body, 2000, 'The message'), thread = me.role + ':' + me.uid;
    if (this.sql.exec('SELECT COUNT(*) n FROM msgs WHERE thread=? AND mine=1 AND at>?', thread, Date.now() - MIN).one().n >= 10) throw new Refused(429, 'You are sending messages too quickly. Wait a minute.');
    this.sql.exec('INSERT INTO msgs(thread,mine,body,at,seen) VALUES(?,1,?,?,0)', thread, body, Date.now());
    this.act(me, meta, 'message', 'Wrote to executives', body);
    this.ping();
  }
  do_seenMessages(me, b) {
    const exec = me.role === 'executive';
    const thread = exec ? String(b.thread) : me.role + ':' + me.uid, side = exec ? 1 : 0;
    if (!this.sql.exec('SELECT COUNT(*) n FROM msgs WHERE thread=? AND mine=? AND seen=0', thread, side).one().n) return;
    this.sql.exec('UPDATE msgs SET seen=1 WHERE thread=? AND mine=?', thread, side);
    this.ping();
  }

  // ── missions and announcements ──
  owned(me, kind, id) {
    const old = this.get(kind, String(id));
    if (!old) throw new Refused(404, `That ${kind} no longer exists.`);
    if (me.role === 'operator' && old.byId !== me.uid && !(this.power(me, 'editOthers') && old.clearance <= this.power(me, 'reach'))) throw new Refused(403, `You can only change your own ${kind}s.`);
    return old;
  }
  savePost(me, meta, kind, label, b, fields) {
    const old = b.id ? this.owned(me, kind, b.id) : null;
    const id = b.id ? String(b.id) : randomHex(8), now = Date.now(), reach = this.power(me, 'reach');
    if (level(b.clearance) > reach) throw new Refused(403, `Your operator level can only post up to clearance ${reach}.`);
    // Someone else editing a post cannot change whether its author is named.
    const disclose = old && old.byId !== me.uid ? old.disclose : b.disclose !== false;
    this.put(kind, id, { ...old, ...fields, notes: str(b.notes, 3000), contact: str(b.contact, 300), clearance: level(b.clearance), label: LABELS.includes(b.label) ? b.label : LABELS[0], disclose, at: old?.at || now, updated: now, by: old?.by || me.name, byId: old?.byId || me.uid });
    this.act(me, meta, kind, `${label} ${old ? 'edited' : 'published'}`, `${fields.title} (${fields.level ? `mission level ${fields.level}, ` : ''}clearance ${b.clearance}${disclose ? '' : ', undisclosed'})`);
    this.ping();
    return { id };
  }
  deletePost(me, meta, kind, label, id) {
    const old = this.owned(me, kind, id);
    this.del(kind, String(id));
    if (kind === 'mission') this.del('join', String(id));
    else { this.del('reads', String(id)); this.sql.exec('DELETE FROM asks WHERE post=?', String(id)); }
    this.act(me, meta, kind, `${label} deleted`, old.title);
    this.ping();
  }
  do_saveMission(me, b, meta) {
    const danger = level(b.level), see = level(b.clearance), must = danger >= REQUIRED_FROM;
    if (danger > this.power(me, 'missionMax')) throw new Refused(403, `Your operator level can only post missions up to level ${this.power(me, 'missionMax')}.`);
    const reqLevels = must ? [1, 2, 3, 4, 5].filter((n) => n >= see && Array.isArray(b.reqLevels) && b.reqLevels.includes(n)) : [];
    const reqOperators = must && Array.isArray(b.reqOperators) ? b.reqOperators.map(String).filter((id) => this.get('operator', id)) : [];
    if (must && !reqLevels.length && !reqOperators.length) throw new Refused(400, 'Missions at level 3 and above are required. Choose who must take part, at a clearance that can see it.');
    return this.savePost(me, meta, 'mission', 'Mission', b, {
      level: danger, reqLevels, reqOperators, demote: must ? Math.min(4, Math.max(1, Math.round(Number(b.demote)) || 1)) : 0,
      title: str(b.title, 120, 'The mission name'), details: str(b.details, 8000, 'What they need to know'),
      status: STATUSES.includes(b.status) ? b.status : 'planned', place: str(b.place, 120), when: str(b.when, 120),
    });
  }
  do_deleteMission(me, b, meta) { this.deletePost(me, meta, 'mission', 'Mission', b.id); }
  do_saveAnnouncement(me, b, meta) {
    return this.savePost(me, meta, 'announcement', 'Announcement', b, { title: str(b.title, 120, 'The title'), body: str(b.body, 4000, 'The announcement'), pinned: !!b.pinned });
  }
  do_deleteAnnouncement(me, b, meta) { this.deletePost(me, meta, 'announcement', 'Announcement', b.id); }

  // ── people ──
  codeTaken(h, except) { return [...this.list('personnel'), ...this.list('operator')].some((u) => (u.hash === h || u.duress === h) && u.id !== except); }
  saveAccount(me, meta, role, b, { codeHash, duressHash, builtIn }, fields) {
    const old = b.id ? this.get(role, String(b.id)) : null;
    if (b.id && !old) throw new Refused(404, 'That account no longer exists.');
    if (!old && !codeHash) throw new Refused(400, 'The access code is empty.');
    if ((codeHash || duressHash || b.noDuress) && !this.power(me, 'addCodes')) throw new Refused(403, 'Your operator level cannot add or change access codes.');
    const reach = this.power(me, 'reach');
    if (role === 'personnel' && (fields.clearance > reach || old?.clearance > reach)) throw new Refused(403, `Your operator level can only manage personnel up to clearance ${reach}.`);
    // Only executives can switch the device check off.
    const bind = me.role === 'executive' ? b.bind !== false : old?.bind ?? true;
    const id = b.id ? String(b.id) : randomHex(8), name = str(b.name, 60, 'The nickname');
    const finalCode = codeHash || old.hash, finalDuress = duressHash || (b.noDuress ? null : old?.duress || null);
    if (finalCode === finalDuress) throw new Refused(400, 'The duress code must be different from the normal code.');
    for (const h of [codeHash, duressHash]) {
      if (h && (this.codeTaken(h, id) || h === builtIn || h === this.get('config', 'execHash'))) throw new Refused(409, 'That code cannot be used. Choose a different one.');
    }
    const next = { ...old, name, ...fields, bind, devices: old?.devices || [], disabled: !!b.disabled, hash: finalCode, duress: finalDuress, at: old?.at || Date.now() };
    if (!next.bind && !next.locked?.duress) delete next.locked;
    this.put(role, id, next);
    if (old && (codeHash || next.disabled)) this.endSessions(role, id);
    const notes = [role === 'personnel' && old?.clearance !== next.clearance ? `clearance level ${next.clearance}` : '', role === 'operator' && old?.level !== next.level ? `operator level ${next.level}` : '', role === 'operator' && (old?.extra || []).join() !== (next.extra || []).join() ? `extra permissions: ${next.extra.join(', ') || 'none'}` : '', old && codeHash ? 'new code' : '', duressHash ? 'duress code set' : b.noDuress && old?.duress ? 'duress code removed' : '', old && old.disabled !== next.disabled ? (next.disabled ? 'access disabled' : 'access restored') : '', old && old.bind !== next.bind ? `device check ${next.bind ? 'on' : 'off'}` : ''].filter(Boolean);
    this.act(me, meta, role, `${role === 'operator' ? 'Operator' : 'Personnel'} ${old ? 'updated' : 'added'}`, name + (notes.length ? ` (${notes.join(', ')})` : ''));
    this.ping();
    return { id };
  }
  deleteAccount(me, meta, role, id) {
    const old = this.get(role, String(id));
    if (!old) return;
    this.del(role, String(id));
    this.endSessions(role, String(id));
    this.act(me, meta, role, `${role === 'operator' ? 'Operator' : 'Personnel'} removed`, old.name);
    this.ping();
  }
  do_savePersonnel(me, b, meta, h) { return this.saveAccount(me, meta, 'personnel', b, h, { clearance: level(b.clearance) }); }
  do_deletePersonnel(me, b, meta) { this.deleteAccount(me, meta, 'personnel', b.id); }
  do_saveOperator(me, b, meta, h) { 
    const extra = (Array.isArray(b.extra) ? b.extra : []).filter((p) => Object.hasOwn(POWERS, p) && !NUMERIC.includes(p));
    return this.saveAccount(me, meta, 'operator', b, h, { level: level(b.level), extra }); }
  do_deleteOperator(me, b, meta) { this.deleteAccount(me, meta, 'operator', b.id); }
  account(me, b) {
    const role = b.role === 'operator' ? 'operator' : 'personnel';
    if (role === 'operator' && me.role !== 'executive') throw new Refused(403, 'Only executives can manage operators.');
    const u = this.get(role, String(b.id));
    if (!u) throw new Refused(404, 'That account no longer exists.');
    return { role, id: String(b.id), u };
  }
  do_decideDevice(me, b, meta) {
    const { role, id, u } = this.account(me, b);
    const d = u.devices.find((x) => x.key === b.key && !x.ok);
    if (!d) throw new Refused(404, 'That device is no longer waiting.');
    // Approving binds this one device and drops any others that were waiting.
    u.devices = b.approve ? [{ ...d, ok: true }] : u.devices.filter((x) => x !== d);
    // It can also settle the nickname and clearance in the same step.
    if (b.approve && role === 'personnel' && b.clearance !== undefined) u.clearance = level(b.clearance);
    if (b.approve && b.name !== undefined) u.name = str(b.name, 60, 'The nickname');
    this.put(role, id, u);
    this.act(me, meta, 'unlocked', b.approve ? 'Device approved' : 'Device refused', `${u.name}, ${d.name}, ${d.ip}${b.approve && role === 'personnel' ? ` (clearance level ${u.clearance})` : ''}`);
    this.ping();
  }
  do_unlock(me, b, meta) {
    const { role, id, u } = this.account(me, b);
    const { locked, ...rest } = u;
    this.put(role, id, { ...rest, devices: b.newDevice ? [] : u.devices });
    this.endSessions(role, id);
    this.act(me, meta, 'unlocked', 'Code unlocked', `${u.name}, ${b.newDevice ? 'next device needs approval' : 'same device as before'}`);
    this.ping();
  }
  do_resetDevices(me, b, meta) {
    const { role, id, u } = this.account(me, b);
    this.put(role, id, { ...u, devices: [] });
    this.endSessions(role, id);
    this.act(me, meta, 'unlocked', 'Device removed', `${u.name}, next device needs approval`);
    this.ping();
  }
  do_setPerms(me, b, meta) {
    const op = b.table === 'powers', base = op ? POWERS : PERMS, before = op ? this.powers() : this.perms(), next = {}, changes = [];
    for (const p of Object.keys(base)) {
      const row = b.rows?.[p];
      if (!Array.isArray(row) || row.length !== 5) throw new Refused(400, 'The permissions could not be read.');
      next[p] = row.map((v) => (p === 'idle' ? idleOf(v) : NUMERIC.includes(p) ? level(v) : v ? 1 : 0));
      next[p].forEach((v, i) => { if (v !== before[p][i]) changes.push(`level ${i + 1} ${p} ${NUMERIC.includes(p) ? v : v ? 'on' : 'off'}`); });
    }
    this.put('config', op ? 'powers' : 'perms', next);
    if (changes.length) this.act(me, meta, 'security', `${op ? 'Operator' : 'Clearance'} permissions changed`, changes.join(', '));
    this.ping();
  }

  // ── broadcasts: shown in front of everything until acknowledged ──
  do_sendPopup(me, b, meta) {
    const to = ['all', 'personnel', 'operator', 'some'].includes(b.to) ? b.to : 'all';
    const people = to === 'some' ? (Array.isArray(b.people) ? b.people.map(String) : []).filter((k) => { const [role, id] = k.split(':'); return MEMBERS.includes(role) && this.get(role, id || ''); }) : [];
    if (to === 'some' && !people.length) throw new Refused(400, 'Choose at least one person.');
    const title = str(b.title, 120, 'The title'), id = randomHex(8);
    this.put('popup', id, { title, body: str(b.body, 2000, 'The message'), emergency: !!b.emergency, to, people, at: Date.now() });
    this.act(me, meta, 'popup', b.emergency ? 'Emergency broadcast sent' : 'Pop-up message sent', `${title} (to ${to === 'some' ? people.map((k) => this.get(...k.split(':')).name).join(', ') : { all: 'everyone', personnel: 'all personnel', operator: 'all operators' }[to]})`);
    this.ping();
    return { id };
  }
  do_deletePopup(me, b, meta) {
    const old = this.get('popup', String(b.id));
    if (!old) return;
    this.del('popup', String(b.id)); this.del('reads', String(b.id));
    this.act(me, meta, 'popup', 'Pop-up message removed', old.title);
    this.ping();
  }
  do_ackPopup(me, b, meta) {
    const p = this.get('popup', String(b.id)), reads = this.get('reads', String(b.id)) || {}, key = `${me.role}:${me.uid}`;
    if (!p || reads[key] || !this.popupFor(p, me.role, me.user, me.uid)) return;
    this.put('reads', String(b.id), { ...reads, [key]: Date.now() });
    this.act(me, meta, 'popup', 'Acknowledged a pop-up message', p.title);
    this.ping();
  }

  // ── system ──
  setTimed(me, b, meta, key, label) {
    const mins = Number(b.minutes) || 0;
    if (mins < 0 || mins > 43200) throw new Refused(400, 'Choose a duration of 30 days or less.');
    const v = { on: !!b.on, reason: str(b.reason, 300), until: b.on && mins ? Date.now() + mins * MIN : null, at: Date.now() };
    this.put('config', key, v);
    this.act(me, meta, key, `${label} ${v.on ? 'started' : 'ended'}`, v.on ? [v.reason, mins ? `${mins} min` : 'until ended'].filter(Boolean).join(', ') : '');
    this.ping();
  }
  do_setLockdown(me, b, meta) { this.setTimed(me, b, meta, 'lockdown', 'Lockdown'); }
  do_setMaintenance(me, b, meta) { this.setTimed(me, b, meta, 'maintenance', 'Maintenance'); }
  do_replyMessage(me, b, meta) {
    const [role, id] = String(b.thread).split(':');
    if (!['personnel', 'operator'].includes(role) || !this.get(role, id)) throw new Refused(404, 'That account no longer exists.');
    const body = str(b.body, 2000, 'The message');
    this.sql.exec('INSERT INTO msgs(thread,mine,body,at,seen) VALUES(?,0,?,?,0)', role + ':' + id, body, Date.now());
    this.act(me, meta, null, `Replied to ${this.get(role, id).name}`, body);
    this.ping();
  }
  do_setExecCode(me, b, meta, { codeHash }) {
    if (!codeHash) throw new Refused(400, 'The access code is empty.');
    if (this.codeTaken(codeHash)) throw new Refused(409, 'That code cannot be used. Choose a different one.');
    this.put('config', 'execHash', codeHash);
    this.sql.exec("DELETE FROM sessions WHERE role='executive' AND sid<>?", me.sid);
    this.act(me, meta, 'security', 'Executive code changed', 'Other executive sessions were signed out');
    this.ping();
  }
  do_setExecIdle(me, b, meta) { this.put('config', 'execIdle', idleOf(b.minutes)); this.act(me, meta, 'security', 'Executive auto sign-out changed', Number(b.minutes) ? `${b.minutes} min` : 'never'); this.ping(EXEC); }
  do_banIp(me, b, meta) {
    const ip = str(b.ip, 60, 'The IP address');
    if (!/^\d{1,3}(\.\d{1,3}){3}$|^(?=.*:)[0-9a-f:]{3,45}$/i.test(ip)) throw new Refused(400, 'That is not a valid IP address.');
    if (ipKey(ip) === ipKey(meta.ip)) throw new Refused(400, 'That is the network you are using right now.');
    this.put('ban', ipKey(ip), { ip, at: Date.now() });
    this.act(me, meta, 'network', 'Network blocked', ip);
    this.ping();
  }
  do_unbanIp(me, b, meta) { this.del('ban', String(b.id)); this.act(me, meta, 'network', 'Network unblocked', String(b.id).slice(0, 60)); this.ping(); }
  do_endSession(me, b, meta) {
    const s = this.sql.exec('SELECT * FROM sessions WHERE sid=?', String(b.sid)).toArray()[0];
    if (!s) return;
    this.sql.exec('DELETE FROM sessions WHERE sid=?', s.sid);
    this.act(me, meta, 'security', 'Session ended', s.role === 'executive' ? 'Executive' : this.get(s.role, s.uid)?.name || 'Removed account');
    this.ping();
  }
  do_saveAlert(me, b, meta) {
    const email = str(b.email, 200, 'The email address');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Refused(400, 'That is not a valid email address.');
    const actions = (Array.isArray(b.actions) ? b.actions : []).filter((a) => Object.hasOwn(ALERTS, a));
    if (!actions.length) throw new Refused(400, 'Choose at least one action to be emailed about.');
    const people = (Array.isArray(b.people) ? b.people : []).filter((p) => { const [r, id] = String(p).split(':'); return STAFF.concat('personnel').includes(r) && r !== 'executive' && this.get(r, id || ''); });
    if (b.only && !people.length) throw new Refused(400, 'Choose at least one person, or switch to everyone.');
    const old = b.id ? this.get('alert', String(b.id)) : null, id = old ? String(b.id) : randomHex(8);
    if (!old && this.list('alert').length >= 20) throw new Refused(400, 'You can have 20 email alerts at most.');
    this.put('alert', id, { ...old, email, actions, people, paused: !!b.paused, at: old?.at || Date.now() });
    this.act(me, meta, 'security', `Email alert ${old ? 'updated' : 'added'}`, email);
    this.ping(EXEC);
    return { id };
  }
  do_deleteAlert(me, b, meta) {
    const old = this.get('alert', String(b.id));
    if (!old) return;
    this.del('alert', String(b.id));
    this.act(me, meta, 'security', 'Email alert deleted', old.email);
    this.ping(EXEC);
  }
  async do_testAlert(me, b) {
    const rule = this.get('alert', String(b.id));
    if (!rule) throw new Refused(404, 'That email alert no longer exists.');
    return { result: await this.email({ ...rule, id: String(b.id) }, 'SC Intelligence: test email', 'This is a test. If you can read it, your email alerts work.') };
  }
}
