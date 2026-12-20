'use strict';
/*
  خادم «دعم فني»
  - يقدّم صفحة المشرف (index.html) عبر HTTPS (توفره منصة الاستضافة).
  - يدير الرموز المؤقتة (6 أرقام) ويمرر رسائل الإشارة (WebRTC) بين المشرف وصاحب الهاتف.
  - لا يمرّ عبره فيديو الشاشة: الفيديو يذهب مباشرة بين الجهازين (أو عبر خادم TURN المشفّر).
  - لا يسجّل الرموز ولا كلمات المرور ولا أي محتوى.
*/

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

// ------------------------------------------------------------------ الإعدادات
const PORT = Number(process.env.PORT) || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const TRUST_PROXY_HOPS = Number(process.env.TRUST_PROXY_HOPS || 1); // عدد الوسطاء قبل الخادم
const STUN_URLS = (process.env.STUN_URLS || 'stun:stun.l.google.com:19302').split(',').map(s => s.trim()).filter(Boolean);
const TURN_URLS = (process.env.TURN_URLS || '').split(',').map(s => s.trim()).filter(Boolean);
const TURN_SECRET = process.env.TURN_SECRET || '';
const ICE_SERVERS_JSON = process.env.ICE_SERVERS_JSON || '';

const CODE_TTL_MS = 5 * 60 * 1000;          // صلاحية الرمز: 5 دقائق
const CONSENT_TIMEOUT_MS = 2 * 60 * 1000;   // مهلة موافقة صاحب الهاتف
const MAX_SESSION_MS = 2 * 60 * 60 * 1000;  // أقصى مدة للجلسة: ساعتان

if (ADMIN_PASSWORD.length < 8) {
  console.error('خطأ: يجب ضبط متغير البيئة ADMIN_PASSWORD (8 أحرف على الأقل).');
  process.exit(1);
}

// ------------------------------------------------------------------ تحديد المحاولات
class Limiter {
  constructor(max, windowMs, blockMs) {
    this.max = max; this.windowMs = windowMs; this.blockMs = blockMs; this.map = new Map();
  }
  _entry(key) {
    const now = Date.now();
    let e = this.map.get(key);
    if (!e || now - e.first > this.windowMs) {
      e = { n: 0, first: now, blockedUntil: e ? e.blockedUntil : 0 };
      this.map.set(key, e);
    }
    return e;
  }
  isBlocked(key) { const e = this.map.get(key); return !!e && e.blockedUntil > Date.now(); }
  fail(key) {
    const e = this._entry(key); e.n++;
    if (e.n >= this.max) e.blockedUntil = Date.now() + this.blockMs;
  }
  take(key) { const e = this._entry(key); e.n++; return e.n <= this.max; }
  clear(key) { this.map.delete(key); }
  sweep() {
    const now = Date.now();
    for (const [k, e] of this.map) if (now - e.first > this.windowMs && e.blockedUntil < now) this.map.delete(k);
  }
}
const loginLimiter = new Limiter(5, 15 * 60e3, 15 * 60e3);   // كلمة المرور: 5 أخطاء ثم حظر 15 دقيقة
const joinLimiter = new Limiter(5, 10 * 60e3, 15 * 60e3);    // الرمز: 5 أخطاء ثم حظر 15 دقيقة
const globalJoinLimiter = new Limiter(60, 10 * 60e3, 10 * 60e3); // حماية عامة ضد التخمين الموزّع
const codeLimiter = new Limiter(10, 10 * 60e3, 0);           // طلبات الرمز لكل عنوان
setInterval(() => [loginLimiter, joinLimiter, globalJoinLimiter, codeLimiter].forEach(l => l.sweep()), 60e3).unref();

// ------------------------------------------------------------------ أدوات
const sha = s => crypto.createHash('sha256').update(String(s)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));

function clientIp(req) {
  const xff = (req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  if (xff.length) return xff[Math.max(0, xff.length - TRUST_PROXY_HOPS)];
  return req.socket.remoteAddress || 'unknown';
}

function iceServers() {
  if (ICE_SERVERS_JSON) {
    try { const v = JSON.parse(ICE_SERVERS_JSON); if (Array.isArray(v)) return v; } catch (_) { /* تجاهل */ }
  }
  const list = [{ urls: STUN_URLS }];
  if (TURN_URLS.length && TURN_SECRET) {
    // بيانات اعتماد مؤقتة (ساعة واحدة) بنمط coturn "use-auth-secret"
    const user = (Math.floor(Date.now() / 1000) + 3600) + ':support';
    const credential = crypto.createHmac('sha1', TURN_SECRET).update(user).digest('base64');
    list.push({ urls: TURN_URLS, username: user, credential });
  }
  return list;
}

// رمز دخول يدوم 30 يوماً ليتذكر الموقع هاتف المشرف (موقّع بكلمة المرور، فتغييرها يُبطله)
function makeToken() {
  const exp = Date.now() + 30 * 24 * 3600 * 1000;
  const sig = crypto.createHmac('sha256', ADMIN_PASSWORD).update('t' + exp).digest('hex');
  return exp + '.' + sig;
}
function checkToken(t) {
  if (typeof t !== 'string' || t.length > 200) return false;
  const [exp, sig] = t.split('.');
  if (!exp || !sig || !(Number(exp) > Date.now())) return false;
  const good = crypto.createHmac('sha256', ADMIN_PASSWORD).update('t' + exp).digest('hex');
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
}

function send(ws, obj) {
  if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj));
}

// ------------------------------------------------------------------ خادم HTTP (الصفحة فقط)
const INDEX_HTML = fs.readFileSync(path.join(__dirname, 'index.html'));
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Strict-Transport-Security': 'max-age=31536000',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data:; media-src 'self' blob:; connect-src 'self' wss: ws:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
};

const server = http.createServer((req, res) => {
  let p = '/';
  try { p = new URL(req.url, 'http://x').pathname; } catch (_) { /* تجاهل */ }
  if (p === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
  if ((p === '/' || p === '/index.html') && (req.method === 'GET' || req.method === 'HEAD')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...SEC_HEADERS });
    return res.end(req.method === 'HEAD' ? undefined : INDEX_HTML);
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('غير موجود');
});

// ------------------------------------------------------------------ الجلسات
const sessions = new Map(); // code -> { code, helper, admin, state, timers }
// الحالات: waiting (رمز منتظر) -> pending (مشرف انضم وينتظر الموافقة) -> active (وافق صاحب الهاتف)

function newCode() {
  for (let i = 0; i < 50; i++) {
    const c = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    if (!sessions.has(c)) return c;
  }
  return null;
}

function endSession(s, initiator, reason) {
  if (!s || s.closed) return;
  s.closed = true;
  Object.values(s.timers).forEach(t => clearTimeout(t));
  sessions.delete(s.code);
  if (s.helper && s.helper !== initiator) send(s.helper, { type: 'ended', reason });
  if (s.admin && s.admin !== initiator) send(s.admin, { type: 'ended', reason });
  if (s.helper) { s.helper.code = null; try { s.helper.close(1000); } catch (_) { /* تجاهل */ } }
  if (s.admin) s.admin.code = null;
}

function onHelper(ws, m) {
  const s = ws.code ? sessions.get(ws.code) : null;
  switch (m.type) {
    case 'request_code': {
      if (ws.code || ws.requested) return send(ws, { type: 'error', message: 'تم طلب رمز بالفعل' });
      ws.requested = true;
      if (!codeLimiter.take(ws.ip)) { send(ws, { type: 'error', message: 'طلبات كثيرة. انتظر بضع دقائق ثم حاول.' }); return ws.close(1000); }
      const code = newCode();
      if (!code) { send(ws, { type: 'error', message: 'الخادم مشغول. حاول لاحقاً.' }); return ws.close(1000); }
      const sess = { code, helper: ws, admin: null, state: 'waiting', timers: {}, closed: false };
      sess.timers.expire = setTimeout(() => {
        if (sess.state === 'waiting') { send(ws, { type: 'code_expired' }); endSession(sess, null, 'expired'); }
      }, CODE_TTL_MS);
      sessions.set(code, sess);
      ws.code = code;
      return send(ws, { type: 'code', code, ttl: CODE_TTL_MS / 1000 });
    }
    case 'granted': // صاحب الهاتف وافق وبدأ التقاط الشاشة
      if (s && s.state === 'pending') {
        s.state = 'active';
        clearTimeout(s.timers.consent);
        send(s.admin, { type: 'granted' });
      }
      return;
    case 'signal':
      if (s && s.admin && (s.state === 'pending' || s.state === 'active') && m.data && typeof m.data === 'object') {
        send(s.admin, { type: 'signal', data: m.data });
      }
      return;
    case 'deny':
      if (s) endSession(s, ws, 'denied');
      return;
    case 'end':
      if (s) endSession(s, ws, 'helper_left');
      return;
  }
}

function onAdmin(ws, m) {
  if (m.type === 'login') {
    if (loginLimiter.isBlocked(ws.ip)) return send(ws, { type: 'login_failed', message: 'تم إيقاف المحاولات مؤقتاً. حاول بعد 15 دقيقة.' });
    if (typeof m.password === 'string' && safeEqual(m.password, ADMIN_PASSWORD)) {
      loginLimiter.clear(ws.ip);
      ws.authed = true;
      return send(ws, { type: 'login_ok', token: makeToken() });
    }
    if (m.token !== undefined) {
      if (checkToken(m.token)) { ws.authed = true; return send(ws, { type: 'login_ok' }); }
      loginLimiter.fail(ws.ip);
      return send(ws, { type: 'login_failed', message: '', expired: true });
    }
    loginLimiter.fail(ws.ip);
    return send(ws, { type: 'login_failed', message: 'كلمة المرور غير صحيحة.' });
  }
  if (!ws.authed) return send(ws, { type: 'need_login' });

  const s = ws.code ? sessions.get(ws.code) : null;
  switch (m.type) {
    case 'join': {
      if (ws.code) return;
      if (joinLimiter.isBlocked(ws.ip) || globalJoinLimiter.isBlocked('all')) {
        return send(ws, { type: 'join_failed', message: 'تم إيقاف المحاولات مؤقتاً. حاول بعد قليل.' });
      }
      const code = String(m.code || '');
      const target = /^\d{6}$/.test(code) ? sessions.get(code) : null;
      if (!target || target.state !== 'waiting') {
        joinLimiter.fail(ws.ip); globalJoinLimiter.fail('all');
        return send(ws, { type: 'join_failed', message: 'الرمز غير صحيح أو منتهي الصلاحية.' });
      }
      joinLimiter.clear(ws.ip);
      target.state = 'pending';          // الرمز يُستخدم مرة واحدة فقط
      target.admin = ws; ws.code = code;
      clearTimeout(target.timers.expire);
      target.timers.consent = setTimeout(() => { if (target.state === 'pending') endSession(target, null, 'consent_timeout'); }, CONSENT_TIMEOUT_MS);
      target.timers.max = setTimeout(() => endSession(target, null, 'max_time'), MAX_SESSION_MS);
      const ice = iceServers();
      send(ws, { type: 'joined', iceServers: ice });
      send(target.helper, { type: 'ice', iceServers: ice });
      send(target.helper, { type: 'admin_request' });
      return;
    }
    case 'signal':
      if (s && s.helper && m.data && typeof m.data === 'object') send(s.helper, { type: 'signal', data: m.data });
      return;
    case 'end':
      if (s) endSession(s, ws, 'admin');
      return;
  }
}

// ------------------------------------------------------------------ WebSocket
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

function originOk(req) {
  const o = req.headers.origin;
  if (!o) return true; // غير المتصفحات؛ ما زالت تحتاج كلمة المرور
  try { return new URL(o).host === req.headers.host; } catch (_) { return false; }
}

server.on('upgrade', (req, socket, head) => {
  let p = '';
  try { p = new URL(req.url, 'http://x').pathname; } catch (_) { /* تجاهل */ }
  if (p !== '/ws/helper' && p !== '/ws/admin') return socket.destroy();
  if (p === '/ws/admin' && !originOk(req)) return socket.destroy();
  wss.handleUpgrade(req, socket, head, ws => {
    ws.role = p === '/ws/admin' ? 'admin' : 'helper';
    ws.ip = clientIp(req);
    wss.emit('connection', ws, req);
  });
});

wss.on('connection', ws => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    let m;
    try { m = JSON.parse(data.toString()); } catch (_) { return; }
    if (!m || typeof m.type !== 'string') return;
    try { (ws.role === 'admin' ? onAdmin : onHelper)(ws, m); } catch (e) { console.error('خطأ:', e.message); }
  });
  ws.on('close', () => {
    const s = ws.code ? sessions.get(ws.code) : null;
    if (s) endSession(s, ws, ws.role === 'admin' ? 'admin_left' : 'helper_left');
  });
  ws.on('error', () => { /* يُعالج عند الإغلاق */ });
});

setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    try { ws.ping(); } catch (_) { /* تجاهل */ }
  }
}, 30e3).unref();

process.on('uncaughtException', e => console.error('uncaught:', e.message));
server.listen(PORT, () => console.log('خادم دعم فني يعمل على المنفذ ' + PORT));
