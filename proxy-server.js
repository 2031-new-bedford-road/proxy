// Web proxy v3: WebSockets, JS rewriting (fake location), cookie emulation, about:blank cloak, login page.
// Windows PowerShell:  $env:PROXY_PASSWORD="secret"; node proxy-server.js     then open http://localhost:3000
const http = require('http');
const https = require('https');
const dns = require('dns');
const net = require('net');
const zlib = require('zlib');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = process.env.PORT || 3000;
const PASSWORD = process.env.PROXY_PASSWORD || '';
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1'; // local testing only. Never enable when public.
const MAX_BODY = 50 * 1024 * 1024;

if (!PASSWORD) console.warn('WARNING: PROXY_PASSWORD is not set. Do not expose this publicly without it.');

// ================================================================ pages
const css = `body{font-family:system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;background:#f5f5f4;color:#222}
.box{width:min(92vw,560px)}form{display:flex;gap:8px}input[type=text],input[type=password]{flex:1;padding:12px;font-size:16px;border:1px solid #ccc;border-radius:8px}
button{padding:12px 20px;font-size:16px;border:0;border-radius:8px;background:#222;color:#fff;cursor:pointer}
label{display:block;margin-top:12px;font-size:14px}a.l{font-size:14px;color:#555;cursor:pointer;text-decoration:underline;display:inline-block;margin-top:10px}.m{color:#b00;font-size:14px}`;

const loginPage = (msg) => `<!doctype html><html><head><meta charset="utf-8"><title>Sign in</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>${css}</style></head><body><div class="box">
<form method="POST" action="/__px/login"><input type="password" name="password" placeholder="Password" autofocus required><button>Enter</button></form>
<p class="m">${msg}</p></div></body></html>`;

const homePage = `<!doctype html><html><head><meta charset="utf-8"><title>Home</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>${css}</style></head><body><div class="box">
<form id="f"><input type="text" id="u" placeholder="Enter a URL or search term" autocomplete="off" autofocus required><button>Go</button></form>
<label><input type="checkbox" id="c" checked> Open in about:blank</label>
<a class="l" id="self">Open this whole page in about:blank</a>
<script>
var c=document.getElementById('c');
try{var s=localStorage.getItem('cloak');if(s!==null)c.checked=(s==='1');}catch(e){}
c.onchange=function(){try{localStorage.setItem('cloak',c.checked?'1':'0');}catch(e){}};
function cloak(path){
  var w=window.open('about:blank','_blank');
  if(!w){alert('Popup blocked. Allow popups for this site, or untick the box.');return false;}
  var d=w.document;d.title='New Tab';d.body.style.cssText='margin:0;overflow:hidden';
  var fr=d.createElement('iframe');fr.src=location.origin+path;
  fr.style.cssText='border:0;width:100vw;height:100vh;display:block';d.body.appendChild(fr);return true;
}
document.getElementById('f').onsubmit=function(e){
  e.preventDefault();
  var t=document.getElementById('u').value.trim();if(!t)return;
  if(!/^https?:\\/\\//i.test(t)){t=(/\\s/.test(t)||t.indexOf('.')<0)?'https://duckduckgo.com/?q='+encodeURIComponent(t):'https://'+t;}
  var dest='/proxy?url='+encodeURIComponent(t);
  if(c.checked){cloak(dest);}else{location.href=dest;}
};
document.getElementById('self').onclick=function(){cloak('/');};
</script></div></body></html>`;

// ================================================================ safety + auth
function isPrivate(ip) {
  if (ip.includes(':')) {
    const l = ip.toLowerCase();
    if (l === '::1' || l === '::') return true;
    if (l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80')) return true;
    if (l.startsWith('::ffff:')) { const v4 = l.slice(7); return v4.includes('.') ? isPrivate(v4) : true; }
    return false;
  }
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

function safeLookup(hostname, options, cb) {
  dns.lookup(hostname, options, (err, address, family) => {
    if (err) return cb(err);
    if (!ALLOW_PRIVATE) {
      const list = Array.isArray(address) ? address.map((a) => a.address) : [address];
      if (list.some(isPrivate)) return cb(new Error('Blocked: private address'));
    }
    cb(null, address, family);
  });
}

function literalIpBlocked(target) {
  const host = target.hostname.replace(/^\[|\]$/g, '');
  return !ALLOW_PRIVATE && net.isIP(host) && isPrivate(host);
}

const safeEq = (a, b) => crypto.timingSafeEqual(
  crypto.createHash('sha256').update(a).digest(), crypto.createHash('sha256').update(b).digest());

const authTokens = new Set();
const failures = new Map();
const clientIp = (req) => req.headers['cf-connecting-ip'] || req.socket.remoteAddress;
const isHttps = (req) => (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https' ||
  /https/.test(req.headers['cf-visitor'] || '');
const cookieAttrs = (req) => (isHttps(req) ? 'Path=/; HttpOnly; SameSite=None; Secure' : 'Path=/; HttpOnly; SameSite=Lax');

function authed(req) {
  if (!PASSWORD) return true;
  const h = req.headers.authorization || '';
  if (h.startsWith('Basic ') && safeEq(Buffer.from(h.slice(6), 'base64').toString().split(':').slice(1).join(':'), PASSWORD)) return true;
  const tok = parseCookies(req.headers.cookie).__px_auth;
  return !!tok && authTokens.has(tok);
}

function handleLogin(req, res) {
  const ip = clientIp(req);
  const f = failures.get(ip) || { n: 0, t: Date.now() };
  if (Date.now() - f.t > 10 * 60 * 1000) { f.n = 0; f.t = Date.now(); }
  if (f.n >= 10) return fail(res, 429, 'Too many attempts. Try again later.');
  readBody(req, (err, body) => {
    const pw = new URLSearchParams((body || Buffer.alloc(0)).toString('utf8')).get('password') || '';
    if (safeEq(pw, PASSWORD)) {
      failures.delete(ip);
      const tok = crypto.randomBytes(24).toString('hex');
      authTokens.add(tok);
      res.writeHead(303, { Location: '/', 'Set-Cookie': `__px_auth=${tok}; ${cookieAttrs(req)}; Max-Age=2592000` });
      return res.end();
    }
    f.n++; failures.set(ip, f);
    res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(loginPage('Wrong password.'));
  });
}

// ================================================================ cookie jar (server side, per session)
const jars = new Map();

function parseCookies(h) {
  const o = {};
  (h || '').split(';').forEach((p) => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); });
  return o;
}

function getSession(req) {
  let sid = parseCookies(req.headers.cookie).__px_sid;
  let isNew = false;
  if (!sid || !jars.has(sid)) { sid = crypto.randomBytes(16).toString('hex'); jars.set(sid, []); isNew = true; }
  return { sid, jar: jars.get(sid), isNew };
}

function storeCookies(jar, setCookies, host, fromClient) {
  for (const sc of setCookies) {
    const parts = sc.split(';').map((s) => s.trim());
    const eq = parts[0].indexOf('=');
    if (eq < 1) continue;
    const c = { name: parts[0].slice(0, eq), value: parts[0].slice(eq + 1), domain: host, hostOnly: true, path: '/', expires: 0, httpOnly: false };
    let maxAge = null, exp = null;
    for (const p of parts.slice(1)) {
      const i = p.indexOf('=');
      const k = (i < 0 ? p : p.slice(0, i)).toLowerCase();
      const v = i < 0 ? '' : p.slice(i + 1);
      if (k === 'domain' && v) { c.domain = v.replace(/^\./, '').toLowerCase(); c.hostOnly = false; }
      else if (k === 'path' && v.startsWith('/')) c.path = v;
      else if (k === 'max-age') maxAge = parseInt(v, 10);
      else if (k === 'expires') { const t = Date.parse(v); if (!isNaN(t)) exp = t; }
      else if (k === 'httponly') c.httpOnly = true;
    }
    if (fromClient) c.httpOnly = false;
    if (c.domain !== host && !host.endsWith('.' + c.domain)) continue;
    c.expires = maxAge !== null && !isNaN(maxAge) ? Date.now() + maxAge * 1000 : exp || 0;
    for (let i = jar.length - 1; i >= 0; i--) {
      const o = jar[i];
      if (o.name === c.name && o.domain === c.domain && o.path === c.path) jar.splice(i, 1);
    }
    if (!(c.expires && c.expires <= Date.now())) jar.push(c);
  }
}

function matchCookies(jar, host, path) {
  const now = Date.now();
  return jar
    .filter((c) => !(c.expires && c.expires <= now))
    .filter((c) => (c.hostOnly ? host === c.domain : host === c.domain || host.endsWith('.' + c.domain)))
    .filter((c) => path.startsWith(c.path));
}
const cookieHeader = (jar, host, path) => matchCookies(jar, host, path).map((c) => `${c.name}=${c.value}`).join('; ');

// ================================================================ URL / CSS / JS / HTML rewriting
function viaProxy(base, link) {
  try {
    const u = new URL(link, base);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return link;
    const h = u.hash;
    u.hash = '';
    return '/proxy?url=' + encodeURIComponent(u.href) + h;
  } catch { return link; }
}

function rewriteCss(text, base) {
  text = text.replace(/url\(\s*(["']?)(.*?)\1\s*\)/gi, (m, q, u) => {
    if (!u || /^(data:|#|about:|blob:)/i.test(u)) return m;
    return `url(${q}${viaProxy(base, u)}${q})`;
  });
  return text.replace(/@import\s+(["'])(.*?)\1/gi, (m, q, u) => `@import ${q}${viaProxy(base, u)}${q}`);
}

// ---- JS rewriting: `location` -> `__pxL` (a fake Location defined by the injected hook).
// A small tokenizer is used so strings, comments, regexes and property names are left alone.
const REGEX_KW = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
const WINDOWISH = new Set(['window', 'self', 'globalThis', 'top', 'parent', 'frames']);
const ID_START = /[A-Za-z_$\u0080-\uffff]/;
const RE_ID = /[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*/y;
const RE_NUM = /[0-9][0-9A-Za-z_.]*/y;
const isWs = (k) => k <= 32 || k === 0xa0 || k === 0xfeff || k === 0x2028 || k === 0x2029;

function rewriteJs(src, base) {
  if (!src.includes('location') && !/\b(import|export)\b/.test(src)) return src;
  try { return rewriteJsInner(src, base); } catch { return src; }
}

function rewriteJsInner(src, base) {
  const n = src.length;
  const out = [];
  let i = 0;
  const rewriteSpec = (s) => (/^(\.{0,2}\/|https?:\/\/|\/\/)/.test(s) ? viaProxy(base, s) : s);

  function scan(stopAtBrace) {
    const stack = [];
    let prev = null, prev2 = null;
    const tok = (t, v) => { prev2 = prev; prev = { t, v }; };
    const regexOk = () => !prev || (prev.t === 'p' && prev.v !== ')' && prev.v !== ']' && prev.v !== '}') ||
      (prev.t === 'id' && REGEX_KW.has(prev.v));

    while (i < n) {
      const c = src[i];
      const code = src.charCodeAt(i);

      if (isWs(code)) {
        const s = i++;
        while (i < n && isWs(src.charCodeAt(i))) i++;
        out.push(src.slice(s, i));
        continue;
      }

      if (c === '/') {
        const d = src[i + 1];
        if (d === '/') { let j = src.indexOf('\n', i); if (j < 0) j = n; out.push(src.slice(i, j)); i = j; continue; }
        if (d === '*') { let j = src.indexOf('*/', i + 2); j = j < 0 ? n : j + 2; out.push(src.slice(i, j)); i = j; continue; }
        if (regexOk()) {
          let j = i + 1, cls = false, ok = false;
          while (j < n) {
            const ch = src[j];
            if (ch === '\\') { j += 2; continue; }
            if (ch === '\n') break;
            if (cls) { if (ch === ']') cls = false; }
            else if (ch === '[') cls = true;
            else if (ch === '/') { ok = true; break; }
            j++;
          }
          if (ok) {
            j++;
            while (j < n && /[A-Za-z]/.test(src[j])) j++;
            out.push(src.slice(i, j)); i = j; tok('re'); continue;
          }
        }
        out.push('/'); i++; tok('p', '/'); continue;
      }

      if (c === '"' || c === "'") {
        let j = i + 1;
        while (j < n && src[j] !== c) { if (src[j] === '\\') j++; j++; }
        j++;
        const lit = src.slice(i, j);
        const isSpec = prev && ((prev.t === 'id' && (prev.v === 'from' || prev.v === 'import')) ||
          (prev.t === 'p' && prev.v === '(' && prev2 && prev2.t === 'id' && prev2.v === 'import'));
        out.push(isSpec && lit.length >= 2 && lit[lit.length - 1] === c ? c + rewriteSpec(lit.slice(1, -1)) + c : lit);
        i = j; tok('str', ''); continue;
      }

      if (c === '`') {
        out.push('`'); i++;
        while (i < n && src[i] !== '`') {
          if (src[i] === '\\') { out.push(src.slice(i, i + 2)); i += 2; continue; }
          if (src[i] === '$' && src[i + 1] === '{') {
            out.push('${'); i += 2;
            scan(true);
            out.push('}'); i++;
            continue;
          }
          let j = i;
          while (j < n && src[j] !== '`' && src[j] !== '\\' && !(src[j] === '$' && src[j + 1] === '{')) j++;
          out.push(src.slice(i, j)); i = j;
        }
        out.push('`'); i++; tok('str', ''); continue;
      }

      if (code >= 48 && code <= 57) {
        RE_NUM.lastIndex = i;
        const m = RE_NUM.exec(src);
        out.push(m[0]); i += m[0].length; tok('num', ''); continue;
      }

      if (ID_START.test(c)) {
        RE_ID.lastIndex = i;
        const id = RE_ID.exec(src)[0];
        const j = i + id.length;
        const afterDot = prev && prev.t === 'p' && prev.v === '.';

        if (id === 'location' && !afterDot) {
          let k = j;
          while (k < n && isWs(src.charCodeAt(k))) k++;
          const nx = src[k];
          const inObj = stack[stack.length - 1] === '{' && prev && prev.t === 'p' && (prev.v === '{' || prev.v === ',');
          if (inObj && (nx === ':' || nx === '(')) { /* real property key or method: leave alone */ }
          else if (inObj && (nx === ',' || nx === '}')) { out.push('location: __pxL'); i = j; tok('id', 'location'); continue; }
          else { out.push('__pxL'); i = j; tok('id', 'location'); continue; }
        } else if (WINDOWISH.has(id) || id === 'document') {
          const qualOk = !afterDot || (prev2 && prev2.t === 'id' && WINDOWISH.has(prev2.v));
          if (qualOk) {
            const mm = /^\s*\.\s*location(?![\w$\u0080-\uffff])/.exec(src.slice(j, j + 40));
            if (mm) { out.push('__pxL'); i = j + mm[0].length; tok('id', 'location'); continue; }
          }
        }
        out.push(id); i = j; tok('id', id); continue;
      }

      if (c === '}' && stopAtBrace && stack.length === 0) return;
      out.push(c); i++;
      if (c === '(' || c === '[' || c === '{') stack.push(c);
      else if (c === ')' || c === ']' || c === '}') stack.pop();
      tok('p', c);
    }
  }

  scan(false);
  return out.join('');
}

// ---- Runs inside every proxied page (served at /__px/hook.js). Must not reference anything outside itself.
function clientHook(CFG) {
  var PAGE = CFG.page, BASE = CFG.base;
  var P = '/proxy?url=';
  var SKIP = /^(data:|blob:|javascript:|about:|mailto:|tel:|#)/i;
  var _fetch = window.fetch;

  function fromReal() {
    try {
      var q = new URL(location.href);
      if (q.pathname === '/proxy') {
        var t = q.searchParams.get('url');
        if (t) { var u = new URL(t); u.hash = q.hash; return u.href; }
      }
    } catch (e) {}
    return PAGE;
  }
  function px(u) {
    try {
      if (u === null || u === undefined) return u;
      u = String(u);
      if (!u || SKIP.test(u) || u.indexOf(P) === 0 || u.indexOf('/__px/') === 0) return u;
      var a = new URL(u, BASE);
      if (a.origin === location.origin) {
        if (a.pathname === '/proxy' || a.pathname.indexOf('/__px/') === 0) return a.pathname + a.search + a.hash;
        a = new URL(a.pathname + a.search + a.hash, BASE);
      }
      if (a.protocol !== 'http:' && a.protocol !== 'https:') return u;
      var h = a.hash;
      a.hash = '';
      return P + encodeURIComponent(a.href) + h;
    } catch (e) { return u; }
  }
  function unpx(v) {
    try {
      if (!v || typeof v !== 'string') return v;
      var a = new URL(v, location.href);
      if (a.origin === location.origin && a.pathname === '/proxy') {
        var t = a.searchParams.get('url');
        if (t) { var r = new URL(t); r.hash = a.hash; return r.href; }
      }
    } catch (e) {}
    return v;
  }

  // ---------- fake location (the server rewrites `location` in page JS to __pxL)
  var L = {};
  function nav(u, replace) {
    var a, b;
    try { a = new URL(String(u), BASE); b = new URL(fromReal()); } catch (e) { return; }
    var ah = a.hash; a.hash = ''; b.hash = '';
    var same = a.href === b.href;
    if (same && window.top !== window) return;            // stops frame-buster reload loops
    if (same) { if (ah) location.hash = ah; else location.reload(); return; }
    a.hash = ah;
    var dest = px(a.href);
    if (replace) location.replace(dest); else location.assign(dest);
  }
  ['protocol', 'host', 'hostname', 'port', 'pathname', 'search'].forEach(function (k) {
    Object.defineProperty(L, k, {
      enumerable: true,
      get: function () { return new URL(fromReal())[k]; },
      set: function (v) { var u = new URL(fromReal()); u[k] = v; nav(u.href); }
    });
  });
  Object.defineProperty(L, 'href', { enumerable: true, get: fromReal, set: function (v) { nav(v); } });
  Object.defineProperty(L, 'origin', { enumerable: true, get: function () { return new URL(fromReal()).origin; } });
  Object.defineProperty(L, 'hash', { enumerable: true, get: function () { return location.hash; }, set: function (v) { location.hash = v; } });
  L.assign = function (u) { nav(u); };
  L.replace = function (u) { nav(u, true); };
  L.reload = function () { location.reload(); };
  L.toString = function () { return fromReal(); };
  try { L[Symbol.toPrimitive] = function () { return fromReal(); }; } catch (e) {}
  Object.defineProperty(window, '__pxL', { configurable: true, get: function () { return L; }, set: function (v) { nav(v); } });

  function defGet(obj, prop, fn) {
    try { Object.defineProperty(obj, prop, { configurable: true, enumerable: true, get: fn, set: function () {} }); } catch (e) {}
  }
  defGet(Document.prototype, 'URL', fromReal);
  defGet(Document.prototype, 'documentURI', fromReal);
  defGet(Document.prototype, 'domain', function () { return new URL(fromReal()).hostname; });
  defGet(Node.prototype, 'baseURI', function () { return BASE; });
  defGet(window, 'origin', function () { return new URL(fromReal()).origin; });

  // ---------- document.cookie (per-site view, synced to the server jar)
  var CK = {};
  (CFG.cookies || []).forEach(function (c) { CK[c[0]] = c[1]; });
  try {
    Object.defineProperty(Document.prototype, 'cookie', {
      configurable: true, enumerable: true,
      get: function () { return Object.keys(CK).map(function (k) { return k + '=' + CK[k]; }).join('; '); },
      set: function (s) {
        s = String(s);
        var parts = s.split(';'), kv = parts[0], i = kv.indexOf('=');
        if (i < 1) return;
        var name = kv.slice(0, i).trim(), val = kv.slice(i + 1).trim(), dead = false;
        parts.slice(1).forEach(function (p) {
          var j = p.indexOf('='), k = (j < 0 ? p : p.slice(0, j)).trim().toLowerCase(), v = j < 0 ? '' : p.slice(j + 1).trim();
          if (k === 'max-age' && parseInt(v, 10) <= 0) dead = true;
          if (k === 'expires' && Date.parse(v) <= Date.now()) dead = true;
        });
        if (dead) delete CK[name]; else CK[name] = val;
        try {
          if (_fetch) _fetch.call(window, '/__px/cookie', {
            method: 'POST', keepalive: true, credentials: 'same-origin',
            headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: fromReal(), cookie: s })
          });
        } catch (e) {}
      }
    });
  } catch (e) {}

  // ---------- localStorage / sessionStorage / IndexedDB (isolated per proxied site)
  // Every proxied site shares this one real browser origin, so without this, two
  // different sites would read and overwrite each other's storage. Each site's data is
  // namespaced by its real origin and kept in the *real* localStorage/sessionStorage of
  // this page, so it still survives reloads (persistent) or the tab (session) as normal.
  var SITE_ORIGIN = (function () { try { return new URL(PAGE).origin; } catch (e) { return PAGE; } })();

  function makeStorage(prefix, backing) {
    function allKeys() {
      var out = [];
      try {
        for (var i = 0; i < backing.length; i++) {
          var k = backing.key(i);
          if (k && k.indexOf(prefix) === 0) out.push(k.slice(prefix.length));
        }
      } catch (e) {}
      return out;
    }
    var base = {
      getItem: function (k) { try { var v = backing.getItem(prefix + k); return v === undefined ? null : v; } catch (e) { return null; } },
      setItem: function (k, v) { try { backing.setItem(prefix + k, String(v)); } catch (e) { throw e; } },
      removeItem: function (k) { try { backing.removeItem(prefix + k); } catch (e) {} },
      clear: function () { allKeys().forEach(function (k) { try { backing.removeItem(prefix + k); } catch (e) {} }); },
      key: function (i) { return allKeys()[i] == null ? null : allKeys()[i]; }
    };
    return new Proxy(base, {
      get: function (t, p) {
        if (p === 'length') return allKeys().length;
        if (p === Symbol.toStringTag) return 'Storage';
        if (p in t) return typeof t[p] === 'function' ? t[p].bind(t) : t[p];
        if (typeof p === 'string') return t.getItem(p);
        return undefined;
      },
      set: function (t, p, v) {
        if (p === 'length') return true;
        if (p in t) return true; // ignore attempts to overwrite the methods themselves
        t.setItem(p, v);
        return true;
      },
      has: function (t, p) { return p === 'length' || p in t || t.getItem(p) !== null; },
      deleteProperty: function (t, p) { t.removeItem(p); return true; },
      ownKeys: function () { return allKeys().concat(['length']); },
      getOwnPropertyDescriptor: function (t, p) {
        if (p === 'length') return { configurable: true, enumerable: false, value: allKeys().length };
        if (allKeys().indexOf(p) !== -1) return { configurable: true, enumerable: true, value: t.getItem(p) };
        return undefined;
      }
    });
  }

  try {
    var _ls = window.localStorage, _ss = window.sessionStorage;
    var lsView = makeStorage('__px_ls\u0001' + SITE_ORIGIN + '\u0001', _ls);
    var ssView = makeStorage('__px_ss\u0001' + SITE_ORIGIN + '\u0001', _ss);
    Object.defineProperty(window, 'localStorage', { configurable: true, enumerable: true, get: function () { return lsView; } });
    Object.defineProperty(window, 'sessionStorage', { configurable: true, enumerable: true, get: function () { return ssView; } });
  } catch (e) { /* some browsers won't allow replacing these; storage then stays shared across sites */ }

  try {
    var _idb = window.indexedDB;
    if (_idb && _idb.open) {
      var IDB_P = '__px_idb\u0001' + SITE_ORIGIN + '\u0001';
      var _idbOpen = _idb.open.bind(_idb);
      var _idbDel = _idb.deleteDatabase ? _idb.deleteDatabase.bind(_idb) : null;
      var _idbList = _idb.databases ? _idb.databases.bind(_idb) : null;
      var idbView = new Proxy(_idb, {
        get: function (t, p) {
          if (p === 'open') return function (name, version) {
            return version === undefined ? _idbOpen(IDB_P + String(name)) : _idbOpen(IDB_P + String(name), version);
          };
          if (p === 'deleteDatabase' && _idbDel) return function (name) { return _idbDel(IDB_P + String(name)); };
          if (p === 'databases' && _idbList) return function () {
            return _idbList().then(function (list) {
              return (list || []).filter(function (d) { return d.name && d.name.indexOf(IDB_P) === 0; })
                .map(function (d) { return { name: d.name.slice(IDB_P.length), version: d.version }; });
            });
          };
          var v = t[p];
          return typeof v === 'function' ? v.bind(t) : v;
        }
      });
      Object.defineProperty(window, 'indexedDB', { configurable: true, enumerable: true, get: function () { return idbView; } });
    }
  } catch (e) {}

  // ---------- network
  if (_fetch) window.fetch = function (i, init) {
    try {
      if (typeof i === 'string' || i instanceof URL) i = px(i);
      else if (i && i.url) i = new Request(px(i.url), i);
    } catch (e) {}
    return _fetch.call(this, i, init);
  };
  var _open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) {
    var args = [].slice.call(arguments);
    args[1] = px(u);
    return _open.apply(this, args);
  };
  if (navigator.sendBeacon) {
    var _sb = navigator.sendBeacon;
    navigator.sendBeacon = function (u, d) { return _sb.call(navigator, px(u), d); };
  }
  if (window.EventSource) {
    var _ES = window.EventSource;
    window.EventSource = function (u, c) { return new _ES(px(u), c); };
    window.EventSource.prototype = _ES.prototype;
  }
  if (window.Worker) {
    var _W = window.Worker;
    window.Worker = function (u, o) { return new _W(px(u), o); };
    window.Worker.prototype = _W.prototype;
  }
  if (window.WebSocket) {
    var _WS = window.WebSocket;
    var PW = function (u, protocols) {
      var real;
      try { real = new URL(String(u), BASE).href; } catch (e) { real = String(u); }
      var proxied = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/__px/ws?url=' + encodeURIComponent(real);
      var ws = protocols === undefined ? new _WS(proxied) : new _WS(proxied, protocols);
      try { Object.defineProperty(ws, 'url', { get: function () { return real; } }); } catch (e) {}
      return ws;
    };
    PW.prototype = _WS.prototype;
    ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach(function (k) { PW[k] = _WS[k]; });
    window.WebSocket = PW;
  }
  try {
    if (navigator.serviceWorker) navigator.serviceWorker.register = function () { return Promise.reject(new Error('disabled')); };
  } catch (e) {}

  // messages: every proxied page shares one real origin, so don't let a faked origin block delivery
  var _pm = window.postMessage;
  window.postMessage = function (m, o, t) {
    if (typeof o === 'string' && o !== '/') o = '*';
    else if (o && typeof o === 'object' && o.targetOrigin && o.targetOrigin !== '/') o = Object.assign({}, o, { targetOrigin: '*' });
    return _pm.call(this, m, o, t);
  };

  // ---------- element URL properties
  function hookProp(C, prop) {
    if (!C) return;
    var d = Object.getOwnPropertyDescriptor(C.prototype, prop);
    if (!d || !d.set) return;
    Object.defineProperty(C.prototype, prop, {
      configurable: true, enumerable: d.enumerable,
      get: function () { return unpx(d.get.call(this)); },
      set: function (v) { d.set.call(this, px(v)); }
    });
  }
  [[window.HTMLImageElement, 'src'], [window.HTMLScriptElement, 'src'], [window.HTMLLinkElement, 'href'],
   [window.HTMLAnchorElement, 'href'], [window.HTMLIFrameElement, 'src'], [window.HTMLSourceElement, 'src'],
   [window.HTMLMediaElement, 'src'], [window.HTMLEmbedElement, 'src'], [window.HTMLObjectElement, 'data'],
   [window.HTMLInputElement, 'src'], [window.HTMLTrackElement, 'src']
  ].forEach(function (x) { hookProp(x[0], x[1]); });

  ['protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'origin'].forEach(function (k) {
    var d = Object.getOwnPropertyDescriptor(HTMLAnchorElement.prototype, k);
    if (!d || !d.get) return;
    Object.defineProperty(HTMLAnchorElement.prototype, k, {
      configurable: true, enumerable: d.enumerable, set: d.set,
      get: function () { try { return new URL(this.href)[k]; } catch (e) { return d.get.call(this); } }
    });
  });

  var _sa = Element.prototype.setAttribute, _ga = Element.prototype.getAttribute;
  Element.prototype.setAttribute = function (n, v) {
    var ln = String(n).toLowerCase();
    if (ln === 'src' || ln === 'href' || ln === 'poster' || (ln === 'data' && this.tagName === 'OBJECT')) v = px(v);
    return _sa.call(this, n, v);
  };
  Element.prototype.getAttribute = function (n) {
    var v = _ga.call(this, n), ln = String(n).toLowerCase();
    return (ln === 'src' || ln === 'href') ? unpx(v) : v;
  };

  function fixEl(el) {
    if (!el || el.nodeType !== 1 || !_ga) return;
    ['src', 'href', 'poster'].forEach(function (a) {
      var v = _ga.call(el, a);
      if (v && v.indexOf(P) !== 0 && !SKIP.test(v)) _sa.call(el, a, px(v));
    });
  }
  new MutationObserver(function (ms) {
    ms.forEach(function (m) {
      m.addedNodes.forEach(function (n) {
        if (n.nodeType !== 1) return;
        fixEl(n);
        if (n.querySelectorAll) n.querySelectorAll('[src],[href],[poster]').forEach(fixEl);
      });
    });
  }).observe(document, { childList: true, subtree: true });

  // ---------- forms
  function formTarget(f) {
    var act = _ga.call(f, 'action');
    if (act && act.indexOf(P) === 0) return new URL(decodeURIComponent(act.slice(P.length).split('#')[0]));
    return new URL(act || BASE, BASE);
  }
  function handleForm(f) {
    var method = (_ga.call(f, 'method') || 'get').toLowerCase();
    if (method === 'dialog') return false;
    var t = formTarget(f);
    if (method === 'post') { _sa.call(f, 'action', px(t.href)); return false; }
    try { t.search = new URLSearchParams(new FormData(f)).toString(); } catch (e) {}
    var dest = px(t.href);
    if (_ga.call(f, 'target') === '_blank') window.open(dest); else location.href = dest;
    return true;
  }
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (e.defaultPrevented || !f || f.tagName !== 'FORM') return;
    if (handleForm(f)) e.preventDefault();
  }, false);
  var _sub = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function () { if (handleForm(this)) return; return _sub.call(this); };

  // ---------- window.open + history
  var _wo = window.open;
  window.open = function (u, n, f) { return _wo.call(window, u ? px(u) : u, n, f); };
  ['pushState', 'replaceState'].forEach(function (n) {
    var o = history[n];
    history[n] = function (s, t, u) {
      if (u !== null && u !== undefined && u !== '') {
        try { BASE = new URL(String(u), BASE).href; u = px(BASE); } catch (e) {}
      }
      return o.call(this, s, t, u);
    };
  });
  window.addEventListener('popstate', function () { BASE = fromReal(); });
}
const HOOK_JS = '(' + clientHook.toString() + ')(window.__PX_CFG);';

function rewriteHtml(html, pageUrl, jar, injectHook) {
  let base = pageUrl;
  const bm = html.match(/<base\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>/i);
  if (bm) { try { base = new URL(bm[1], pageUrl).href; } catch {} html = html.replace(bm[0], ''); }
  html = html.replace(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/gi, '');
  html = html.replace(/\sintegrity\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '');

  // inline scripts and inline event handlers
  html = html.replace(/(<script\b([^>]*)>)([\s\S]*?)(<\/script\s*>)/gi, (m, open, attrs, code, close) => {
    if (/\bsrc\s*=/i.test(attrs) || !code.trim()) return m;
    const t = (/\btype\s*=\s*["']?([^"'\s>]+)/i.exec(attrs) || [])[1];
    if (t && !/^(text\/javascript|application\/javascript|module|text\/ecmascript|application\/ecmascript)$/i.test(t)) return m;
    return open + rewriteJs(code, base) + close;
  });
  html = html.replace(/(\son[a-z]+\s*=\s*)(?:"([^"]*)"|'([^']*)')/gi, (m, pre, dq, sq) => {
    const v = dq !== undefined ? dq : sq;
    if (!/location/.test(v)) return m;
    const q = dq !== undefined ? '"' : "'";
    return pre + q + rewriteJs(v, base) + q;
  });

  html = html.replace(/(\s)(href|src|poster|data-src|data-href|data-original)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi,
    (m, sp, attr, dq, sq) => {
      const val = (dq !== undefined ? dq : sq).replace(/&amp;/g, '&');
      const q = dq !== undefined ? '"' : "'";
      if (/^\s*javascript:/i.test(val)) {
        const idx = val.indexOf(':');
        return `${sp}${attr}=${q}${val.slice(0, idx + 1)}${rewriteJs(val.slice(idx + 1), base)}${q}`;
      }
      return `${sp}${attr}=${q}${viaProxy(base, val)}${q}`;
    });
  html = html.replace(/(\s)(srcset|data-srcset)\s*=\s*"([^"]*)"/gi, (m, sp, attr, val) => {
    const outv = val.split(',').map((part) => {
      const t = part.trim();
      if (!t) return t;
      const [u, ...rest] = t.split(/\s+/);
      return [viaProxy(base, u.replace(/&amp;/g, '&')), ...rest].join(' ');
    }).join(', ');
    return `${sp}${attr}="${outv}"`;
  });
  html = html.replace(/(<style[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, c, d) => a + rewriteCss(c, base) + d);
  html = html.replace(/(\sstyle\s*=\s*")([^"]*)(")/gi, (m, a, c, d) => (/url\(/i.test(c) ? a + rewriteCss(c, base) + d : m));
  html = html.replace(/(<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["']\s*\d+\s*;\s*url=)([^"']+)/gi,
    (m, a, u) => a + viaProxy(base, u));

  if (!injectHook) return html;
  let cookies = [];
  try {
    const pu = new URL(pageUrl);
    cookies = matchCookies(jar, pu.hostname, pu.pathname).filter((c) => !c.httpOnly).map((c) => [c.name, c.value]);
  } catch {}
  const cfg = JSON.stringify({ page: pageUrl, base, cookies }).replace(/</g, '\\u003c');
  const inject = `<script>window.__PX_CFG=${cfg};</script><script src="/__px/hook.js"></script>`;
  if (/<head(\s[^>]*)?>/i.test(html)) return html.replace(/<head(\s[^>]*)?>/i, (m) => m + inject);
  if (/<html(\s[^>]*)?>/i.test(html)) return html.replace(/<html(\s[^>]*)?>/i, (m) => m + inject);
  return inject + html;
}

// ================================================================ proxying
const DROP = new Set([
  'content-security-policy', 'content-security-policy-report-only', 'x-frame-options', 'strict-transport-security',
  'set-cookie', 'referrer-policy', 'cross-origin-opener-policy', 'cross-origin-embedder-policy',
  'cross-origin-resource-policy', 'permissions-policy', 'report-to', 'nel', 'alt-svc', 'clear-site-data', 'link',
  'connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer',
]);

function fail(res, code, msg) {
  if (res.headersSent) return res.end();
  res.writeHead(code, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(msg);
}

function readBody(req, cb) {
  if (req.method === 'GET' || req.method === 'HEAD') return cb(null, Buffer.alloc(0));
  const chunks = [];
  let n = 0;
  req.on('data', (c) => { n += c.length; if (n > MAX_BODY) return req.destroy(); chunks.push(c); });
  req.on('end', () => cb(null, Buffer.concat(chunks)));
  req.on('error', cb);
}

function decodeStream(up) {
  const enc = (up.headers['content-encoding'] || '').toLowerCase();
  if (enc === 'gzip') return up.pipe(zlib.createGunzip());
  if (enc === 'deflate') return up.pipe(zlib.createInflate());
  if (enc === 'br') return up.pipe(zlib.createBrotliDecompress());
  return up;
}

function collect(stream, cb) {
  const chunks = [];
  stream.on('data', (c) => chunks.push(c));
  stream.on('end', () => cb(null, Buffer.concat(chunks)));
  stream.on('error', cb);
}

function toText(buf, contentType) {
  let cs = (/charset=["']?([\w-]+)/i.exec(contentType) || [])[1];
  if (!cs) cs = (/<meta[^>]+charset=["']?([\w-]+)/i.exec(buf.subarray(0, 2048).toString('latin1')) || [])[1];
  try { return new TextDecoder(cs || 'utf-8').decode(buf); } catch { return buf.toString('utf8'); }
}

function realReferer(req, target) {
  try {
    const r = new URL(req.headers.referer);
    if (r.pathname === '/proxy' && r.searchParams.get('url')) return r.searchParams.get('url');
  } catch {}
  return target.origin + '/';
}

function proxyRequest(req, res, target, sess) {
  readBody(req, (err, body) => {
    if (err) return fail(res, 400, 'Bad request');
    if (literalIpBlocked(target)) return fail(res, 403, 'Blocked: private address');
    const host = target.hostname.replace(/^\[|\]$/g, '');
    const headers = {
      'user-agent': req.headers['user-agent'] || 'Mozilla/5.0',
      accept: req.headers.accept || '*/*',
      'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
      'accept-encoding': 'gzip, deflate, br',
      referer: realReferer(req, target),
    };
    if (req.headers.range) headers.range = req.headers.range;
    if (req.headers['content-type']) headers['content-type'] = req.headers['content-type'];
    if (body.length) headers['content-length'] = body.length;
    if (req.method !== 'GET' && req.method !== 'HEAD') headers.origin = target.origin;
    const ck = cookieHeader(sess.jar, host, target.pathname);
    if (ck) headers.cookie = ck;

    const lib = target.protocol === 'https:' ? https : http;
    const ureq = lib.request(target, { method: req.method, headers, lookup: safeLookup, timeout: 30000 },
      (up) => onUpstream(req, res, target, sess, up));
    ureq.on('timeout', () => ureq.destroy(new Error('Timed out')));
    ureq.on('error', (e) => fail(res, 502, 'Could not fetch the page: ' + e.message));
    res.on('close', () => ureq.destroy());
    ureq.end(body);
  });
}

function onUpstream(req, res, target, sess, up) {
  const host = target.hostname.replace(/^\[|\]$/g, '');
  const status = up.statusCode;
  const type = up.headers['content-type'] || '';
  const low = type.toLowerCase();
  const dest = req.headers['sec-fetch-dest'] || '';

  if (up.headers['set-cookie']) storeCookies(sess.jar, up.headers['set-cookie'], host, false);

  const out = {};
  for (const [k, v] of Object.entries(up.headers)) if (!DROP.has(k)) out[k] = v;
  if (out.location) out.location = viaProxy(target.href, out.location);

  const extra = [];
  if (sess.isNew) extra.push(`__px_sid=${sess.sid}; ${cookieAttrs(req)}`);

  const isHtml = /text\/html|application\/xhtml\+xml/.test(low);
  const isCss = low.includes('text/css');
  const isJs = /javascript|ecmascript/.test(low) && !/worker/.test(dest);
  if (isHtml && (!dest || dest === 'document')) extra.push(`__px_origin=${encodeURIComponent(target.origin)}; ${cookieAttrs(req)}`);
  if (extra.length) out['set-cookie'] = extra;

  const send = (fn) => { try { fn(); } catch (e) { fail(res, 502, 'Bad response from site: ' + e.message); } };

  if ((isHtml || isCss || isJs) && req.method !== 'HEAD' && ![204, 304].includes(status)) {
    collect(decodeStream(up), (err, buf) => {
      if (err) return fail(res, 502, 'Could not decode the page');
      let text = toText(buf, type);
      if (isHtml) {
        const frag = dest === 'empty'; // fetch()/XHR fragment: rewrite URLs but don't inject the hook
        text = rewriteHtml(text, target.href, sess.jar, !frag);
        out['content-type'] = 'text/html; charset=utf-8';
      } else if (isCss) {
        text = rewriteCss(text, target.href);
        out['content-type'] = 'text/css; charset=utf-8';
      } else {
        text = rewriteJs(text, target.href);
        out['content-type'] = (low.split(';')[0].trim() || 'application/javascript') + '; charset=utf-8';
      }
      const data = Buffer.from(text, 'utf8');
      delete out['content-encoding'];
      out['content-length'] = data.length;
      send(() => { res.writeHead(status, out); res.end(data); });
    });
  } else {
    send(() => { res.writeHead(status, out); up.pipe(res); });
  }
}

// Requests that hit the proxy's own origin with a site-relative path go back to the site being browsed.
function guessOrigin(req) {
  try {
    const r = new URL(req.headers.referer);
    if (r.pathname === '/proxy' && r.searchParams.get('url')) return new URL(r.searchParams.get('url')).origin;
  } catch {}
  const c = parseCookies(req.headers.cookie).__px_origin;
  if (c) { try { return decodeURIComponent(c); } catch {} }
  return null;
}

// ================================================================ server
const server = http.createServer((req, res) => {
  let u;
  try { u = new URL(req.url, 'http://localhost'); } catch { return fail(res, 400, 'Bad URL'); }

  if (PASSWORD && u.pathname === '/__px/login' && req.method === 'POST') return handleLogin(req, res);

  if (!authed(req)) {
    if (req.method === 'GET' && (req.headers.accept || '').includes('text/html')) {
      res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(loginPage(''));
    }
    return fail(res, 401, 'Authentication required');
  }

  if (u.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(homePage);
  }

  if (u.pathname === '/__px/hook.js') {
    res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=60' });
    return res.end(HOOK_JS);
  }

  if (u.pathname === '/__px/cookie' && req.method === 'POST') {
    return readBody(req, (err, body) => {
      const sess = getSession(req);
      try {
        const d = JSON.parse(body.toString('utf8'));
        storeCookies(sess.jar, [String(d.cookie)], new URL(d.url).hostname, true);
      } catch {}
      res.writeHead(204, sess.isNew ? { 'Set-Cookie': `__px_sid=${sess.sid}; ${cookieAttrs(req)}` } : {});
      res.end();
    });
  }

  if (u.pathname === '/proxy') {
    let t = (u.searchParams.get('url') || '').trim();
    if (!t) { res.writeHead(302, { Location: '/' }); return res.end(); }
    if (!/^https?:\/\//i.test(t)) t = 'https://' + t;
    let target;
    try { target = new URL(t); } catch { return fail(res, 400, 'Invalid URL'); }
    return proxyRequest(req, res, target, getSession(req));
  }

  const origin = guessOrigin(req);
  if (!origin) return fail(res, 404, 'Not found. Start at the home page.');
  res.writeHead(307, { Location: viaProxy(origin, origin + req.url) });
  res.end();
});

// WebSocket relay: browser <-> /__px/ws?url=wss://real.site/socket <-> real site
server.on('upgrade', (req, socket, head) => {
  socket.on('error', () => {});
  const bail = (line) => { socket.write(`HTTP/1.1 ${line}\r\nConnection: close\r\n\r\n`); socket.destroy(); };
  if (!authed(req)) return bail('401 Unauthorized');
  let u, target;
  try { u = new URL(req.url, 'http://localhost'); } catch { return bail('400 Bad Request'); }
  if (u.pathname !== '/__px/ws') return bail('404 Not Found');
  try { target = new URL(u.searchParams.get('url')); } catch { return bail('400 Bad Request'); }
  if (target.protocol === 'ws:') target.protocol = 'http:';
  else if (target.protocol === 'wss:') target.protocol = 'https:';
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return bail('400 Bad Request');
  if (literalIpBlocked(target)) return bail('403 Forbidden');

  const host = target.hostname.replace(/^\[|\]$/g, '');
  const jar = jars.get(parseCookies(req.headers.cookie).__px_sid) || [];
  const headers = { connection: 'Upgrade', upgrade: 'websocket', origin: target.origin, 'user-agent': req.headers['user-agent'] || 'Mozilla/5.0' };
  ['sec-websocket-key', 'sec-websocket-version', 'sec-websocket-protocol', 'sec-websocket-extensions', 'accept-language']
    .forEach((k) => { if (req.headers[k]) headers[k] = req.headers[k]; });
  const ck = cookieHeader(jar, host, target.pathname);
  if (ck) headers.cookie = ck;

  const lib = target.protocol === 'https:' ? https : http;
  const ureq = lib.request(target, { method: 'GET', headers, lookup: safeLookup });
  ureq.on('upgrade', (ures, usock, uhead) => {
    usock.setTimeout(0);
    let lines = 'HTTP/1.1 101 Switching Protocols\r\n';
    for (let i = 0; i < ures.rawHeaders.length; i += 2) lines += `${ures.rawHeaders[i]}: ${ures.rawHeaders[i + 1]}\r\n`;
    socket.write(lines + '\r\n');
    if (uhead && uhead.length) socket.write(uhead);
    if (head && head.length) usock.write(head);
    usock.pipe(socket);
    socket.pipe(usock);
    usock.on('error', () => socket.destroy());
    socket.on('error', () => usock.destroy());
    usock.on('close', () => socket.destroy());
    socket.on('close', () => usock.destroy());
  });
  ureq.on('response', (r) => { socket.write(`HTTP/1.1 ${r.statusCode} ${r.statusMessage}\r\nConnection: close\r\n\r\n`); socket.end(); r.resume(); });
  ureq.on('error', () => socket.destroy());
  ureq.end();
});

server.listen(PORT, () => console.log(`Proxy running at http://localhost:${PORT}`));
