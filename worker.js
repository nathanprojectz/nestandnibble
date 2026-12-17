/* Nest & Nibble — Cloudflare Worker (D1 + Cloudflare Access + email kode/laporan via Resend) */
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
const txt = u8 => new TextDecoder().decode(u8);
const ymdWIB = ts => new Date(ts + 7 * 3600e3).toISOString().slice(0, 10);
const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const sha = async s => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map(b => b.toString(16).padStart(2, '0')).join('');
const mask = e => { const [a, b] = String(e).split('@'); return a[0] + '•'.repeat(Math.max(2, a.length - 3)) + a.slice(-2) + '@' + b; };

/* ---------- Cloudflare Access ---------- */
let JWKS = null, JWKS_AT = 0;
async function getKeys(team) {
  if (JWKS && Date.now() - JWKS_AT < 3600e3) return JWKS;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error('certs ' + r.status);
  JWKS = (await r.json()).keys || []; JWKS_AT = Date.now(); return JWKS;
}
async function verifyAccess(req, env) {
  const hdr = req.headers.get('cf-access-jwt-assertion');
  const ck = (req.headers.get('cookie') || '').match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  const tok = hdr || (ck && ck[1]);
  if (!tok) return null;
  const p = tok.split('.'); if (p.length !== 3) return null;
  try {
    const head = JSON.parse(txt(b64u(p[0]))), pay = JSON.parse(txt(b64u(p[1])));
    if (pay.exp && pay.exp * 1000 < Date.now()) return null;
    if (pay.iss !== 'https://' + env.TEAM_DOMAIN) return null;
    const aud = Array.isArray(pay.aud) ? pay.aud : [pay.aud];
    if (!aud.includes(env.POLICY_AUD)) return null;
    let jwk = (await getKeys(env.TEAM_DOMAIN)).find(k => k.kid === head.kid);
    if (!jwk) { JWKS = null; jwk = (await getKeys(env.TEAM_DOMAIN)).find(k => k.kid === head.kid); }
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(p[2]), new TextEncoder().encode(p[0] + '.' + p[1]));
    return ok ? { email: pay.email || '' } : null;
  } catch (e) { return null; }
}
async function authed(req, env) {
  const h = req.headers.get('authorization') || '', bt = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  if (bt) {
    if (env.ACCESS_KEY && bt === env.ACCESS_KEY) return { email: 'kode-akses' };
    const r = await env.DB.prepare('SELECT exp FROM sessions WHERE hash=?1').bind(await sha('s|' + bt)).first();
    if (r && r.exp > Date.now()) return { email: env.OWNER_EMAIL || '' };
  }
  if (env.TEAM_DOMAIN && env.POLICY_AUD) { const a = await verifyAccess(req, env); if (a) return a; }
  if (env.ALLOW_OPEN === '1') return { email: '' };   // hanya uji coba, JANGAN dipakai live
  return null;
}

/* ---------- email (Resend) ---------- */
async function sendMail(env, { subject, html, text, attachments }) {
  if (!env.RESEND_API_KEY) return { ok: false, msg: 'RESEND_API_KEY belum dipasang di Cloudflare.' };
  if (!env.OWNER_EMAIL) return { ok: false, msg: 'OWNER_EMAIL belum diisi.' };
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + env.RESEND_API_KEY },
    body: JSON.stringify({ from: env.MAIL_FROM || 'Nest & Nibble <onboarding@resend.dev>', to: [env.OWNER_EMAIL], subject, html, text, attachments })
  });
  if (!r.ok) { let m = ''; try { m = (await r.json()).message || ''; } catch (e) {} return { ok: false, msg: 'Email gagal dikirim (' + r.status + ')' + (m ? ': ' + m : '') }; }
  return { ok: true };
}

/* ---------- handlers ---------- */
const COL = /^[a-z_]{1,24}$/, FLD = /^[A-Za-z_]{1,24}$/;

/* Enam koleksi utama memakai tabel lama `app_data` (data yang sudah ada tetap terbaca).
   Koleksi baru (lv, slog, lock) memakai tabel `records`. */
const APPCOL = new Set(['orders', 'att', 'exp', 'stock', 'day', 'cfg']);

async function records(req, env, url, parts, who) {
  const DB = env.DB;
  if (req.method === 'GET' && parts.length === 3) {
    const c = url.searchParams.get('collection') || '', f = url.searchParams.get('field'), g = url.searchParams.get('gte');
    if (!COL.test(c)) return J({ error: 'collection tidak valid' }, 400);
    if (f && !FLD.test(f)) return J({ error: 'field tidak valid' }, 400);
    const app = APPCOL.has(c), filt = f && g != null;
    let q;
    if (app) q = filt
      ? DB.prepare("SELECT doc_id id, payload data FROM app_data WHERE collection=?1 AND json_extract(payload,'$.'||?2) >= ?3 LIMIT 20000").bind(c, f, g)
      : DB.prepare('SELECT doc_id id, payload data FROM app_data WHERE collection=?1 LIMIT 20000').bind(c);
    else q = filt
      ? DB.prepare("SELECT id,data FROM records WHERE collection=?1 AND json_extract(data,'$.'||?2) >= ?3 LIMIT 20000").bind(c, f, g)
      : DB.prepare('SELECT id,data FROM records WHERE collection=?1 LIMIT 20000').bind(c);
    const { results } = await q.all();
    return J(results.map(r => { let d = null; try { d = JSON.parse(r.data); } catch (e) {} return { id: r.id, data: d }; }));
  }
  if (parts.length === 5) {
    const c = decodeURIComponent(parts[3]), id = decodeURIComponent(parts[4]);
    if (!COL.test(c) || !id || id.length > 200) return J({ error: 'path tidak valid' }, 400);
    const app = APPCOL.has(c);
    if (req.method === 'PUT') {
      const body = await req.text();
      if (body.length > 900000) return J({ error: 'data terlalu besar' }, 413);
      let o; try { o = JSON.parse(body); } catch (e) { return J({ error: 'JSON tidak valid' }, 400); }
      if (!o || typeof o !== 'object' || Array.isArray(o)) return J({ error: 'harus objek' }, 400);
      if (app) await DB.prepare('INSERT INTO app_data(collection,doc_id,payload,updated_at,updated_by) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(collection,doc_id) DO UPDATE SET payload=excluded.payload,updated_at=excluded.updated_at,updated_by=excluded.updated_by').bind(c, id, body, Date.now(), (who && who.email) || 'app').run();
      else await DB.prepare('INSERT INTO records(collection,id,data,updated) VALUES(?1,?2,?3,?4) ON CONFLICT(collection,id) DO UPDATE SET data=excluded.data,updated=excluded.updated').bind(c, id, body, Date.now()).run();
      return J({ ok: true });
    }
    if (req.method === 'DELETE') {
      if (app) await DB.prepare('DELETE FROM app_data WHERE collection=?1 AND doc_id=?2').bind(c, id).run();
      else await DB.prepare('DELETE FROM records WHERE collection=?1 AND id=?2').bind(c, id).run();
      return J({ ok: true });
    }
  }
  return J({ error: 'not found' }, 404);
}

const rnd = n => [...crypto.getRandomValues(new Uint8Array(n))].map(x => x.toString(16).padStart(2, '0')).join('');

/* Masuk lewat kode email: /api/auth/send -> /api/auth/verify -> token sesi 30 hari */
async function authSend(req, env) {
  const now = Date.now();
  const n = await env.DB.prepare('SELECT COUNT(*) c FROM codes WHERE created > ?1').bind(now - 600e3).first();
  if (n && n.c >= 6) return J({ ok: false, msg: 'Terlalu sering meminta kode. Tunggu beberapa menit.' }, 429);
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0'), id = rnd(12);
  await env.DB.prepare('DELETE FROM codes WHERE exp < ?1').bind(now - 3600e3).run();
  await env.DB.prepare('INSERT INTO codes(id,hash,k,exp,tries,created) VALUES(?1,?2,?3,?4,0,?5)').bind(id, await sha(id + '|' + code + '|login'), 'login', now + 600e3, now).run();
  const m = await sendMail(env, {
    subject: 'Kode masuk ' + code + ' · Nest & Nibble',
    text: `Kode masuk Nest & Nibble: ${code}\nBerlaku 10 menit. Abaikan email ini bila bukan Anda.`,
    html: `<div style="font-family:sans-serif"><p>Kode masuk Nest &amp; Nibble:</p><p style="font-size:34px;letter-spacing:8px;font-weight:800">${code}</p><p style="color:#666">Berlaku 10 menit. Abaikan email ini bila bukan Anda.</p></div>`
  });
  if (!m.ok) { await env.DB.prepare('DELETE FROM codes WHERE id=?1').bind(id).run(); return J({ ok: false, msg: m.msg }, 502); }
  return J({ ok: true, id, mask: mask(env.OWNER_EMAIL) });
}
async function authVerify(req, env) {
  let b; try { b = await req.json(); } catch (e) { return J({ ok: false, msg: 'Permintaan tidak valid' }, 400); }
  const id = String(b.id || ''), code = String(b.code || '').trim(), now = Date.now();
  const r = await env.DB.prepare('SELECT * FROM codes WHERE id=?1').bind(id).first();
  if (!r || r.k !== 'login' || r.exp < now) return J({ ok: false, msg: 'Kode kedaluwarsa. Kirim ulang kode.' });
  if (r.tries >= 5) { await env.DB.prepare('DELETE FROM codes WHERE id=?1').bind(id).run(); return J({ ok: false, msg: 'Terlalu banyak salah. Kirim ulang kode.' }); }
  if (r.hash !== await sha(id + '|' + code + '|login')) { await env.DB.prepare('UPDATE codes SET tries=tries+1 WHERE id=?1').bind(id).run(); return J({ ok: false, msg: 'Kode salah' }); }
  await env.DB.prepare('DELETE FROM codes WHERE id=?1').bind(id).run();
  const token = rnd(32);
  await env.DB.prepare('DELETE FROM sessions WHERE exp < ?1').bind(now).run();
  await env.DB.prepare('INSERT INTO sessions(hash,exp,created) VALUES(?1,?2,?3)').bind(await sha('s|' + token), now + 30 * 864e5, now).run();
  return J({ ok: true, token });
}

async function lockSend(req, env) {
  let b; try { b = await req.json(); } catch (e) { return J({ ok: false, msg: 'Permintaan tidak valid' }, 400); }
  const k = String(b.k || '').slice(0, 40), f = String(b.f || 'Kunci').slice(0, 80), now = Date.now();
  if (!k) return J({ ok: false, msg: 'Kunci tidak valid' }, 400);
  const n = await env.DB.prepare('SELECT COUNT(*) c FROM codes WHERE created > ?1').bind(now - 600e3).first();
  if (n && n.c >= 6) return J({ ok: false, msg: 'Terlalu sering meminta kode. Tunggu beberapa menit.' }, 429);
  const code = String(new Uint32Array(crypto.getRandomValues(new Uint32Array(1)))[0] % 10000).padStart(4, '0');
  const id = [...crypto.getRandomValues(new Uint8Array(12))].map(x => x.toString(16).padStart(2, '0')).join('');
  await env.DB.prepare('DELETE FROM codes WHERE exp < ?1').bind(now - 3600e3).run();
  await env.DB.prepare('INSERT INTO codes(id,hash,k,exp,tries,created) VALUES(?1,?2,?3,?4,0,?5)').bind(id, await sha(id + '|' + code + '|' + k), k, now + 600e3, now).run();
  const m = await sendMail(env, {
    subject: 'Kode verifikasi ' + code + ' · Nest & Nibble',
    text: `Kode verifikasi untuk membuka kunci: ${code}\n${f}\nBerlaku 10 menit. Abaikan email ini bila bukan Anda yang meminta.`,
    html: `<div style="font-family:sans-serif"><p>Kode verifikasi untuk membuka kunci:</p><p style="font-size:34px;letter-spacing:8px;font-weight:800">${code}</p><p>${esc(f)}</p><p style="color:#666">Berlaku 10 menit. Abaikan email ini bila bukan Anda yang meminta.</p></div>`
  });
  if (!m.ok) { await env.DB.prepare('DELETE FROM codes WHERE id=?1').bind(id).run(); return J({ ok: false, msg: m.msg }, 502); }
  return J({ ok: true, id });
}

async function lockVerify(req, env, who) {
  let b; try { b = await req.json(); } catch (e) { return J({ ok: false, msg: 'Permintaan tidak valid' }, 400); }
  const id = String(b.id || ''), code = String(b.code || ''), k = String(b.k || ''), now = Date.now();
  const r = await env.DB.prepare('SELECT * FROM codes WHERE id=?1').bind(id).first();
  if (!r || r.exp < now || r.k !== k) return J({ ok: false, msg: 'Kode kedaluwarsa. Kirim ulang kode.' });
  if (r.tries >= 5) { await env.DB.prepare('DELETE FROM codes WHERE id=?1').bind(id).run(); return J({ ok: false, msg: 'Terlalu banyak salah. Kirim ulang kode.' }); }
  if (r.hash !== await sha(id + '|' + code + '|' + k)) {
    await env.DB.prepare('UPDATE codes SET tries=tries+1 WHERE id=?1').bind(id).run();
    return J({ ok: false, msg: 'Kode salah' });
  }
  await env.DB.prepare('DELETE FROM codes WHERE id=?1').bind(id).run();
  return J({ ok: true, rec: { on: 0, exp: now + 15 * 60e3, ts: now, by: (who && who.email) || 'Pemilik', d: ymdWIB(now), u: now } });
}

async function reportSend(req, env) {
  let b; try { b = await req.json(); } catch (e) { return J({ ok: false, msg: 'Permintaan tidak valid' }, 400); }
  const title = String(b.title || 'Laporan').slice(0, 150), fn = String(b.filename || 'laporan.xlsx').replace(/[^\w.\- ()]/g, '_').slice(0, 100), content = String(b.content || '');
  if (!content || content.length > 12e6) return J({ ok: false, msg: 'File kosong atau terlalu besar' }, 413);
  const sum = String(b.summary || '').slice(0, 4000);
  const m = await sendMail(env, {
    subject: title + ' · Nest & Nibble',
    text: title + '\n\n' + sum + '\n\nFile Excel terlampir.',
    html: `<div style="font-family:sans-serif"><h3>${esc(title)}</h3><pre style="font-family:inherit;white-space:pre-wrap">${esc(sum)}</pre><p style="color:#666">File Excel terlampir.</p></div>`,
    attachments: [{ filename: fn, content }]
  });
  return m.ok ? J({ ok: true, mask: mask(env.OWNER_EMAIL) }) : J({ ok: false, msg: m.msg }, 502);
}

/* tabel dibuat otomatis saat pertama kali dipakai (tidak perlu langkah manual di D1) */
let SCHEMA_OK = false;
async function ensureSchema(env) {
  if (SCHEMA_OK) return;
  await env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS app_data (collection TEXT NOT NULL, doc_id TEXT NOT NULL, payload TEXT NOT NULL, updated_at INTEGER, updated_by TEXT, PRIMARY KEY (collection, doc_id))'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS records (collection TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY (collection, id))'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_records_updated ON records (collection, updated)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS codes (id TEXT PRIMARY KEY, hash TEXT NOT NULL, k TEXT NOT NULL, exp INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, exp INTEGER NOT NULL, created INTEGER NOT NULL)')
  ]);
  SCHEMA_OK = true;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS ? env.ASSETS.fetch(req) : new Response('Not found', { status: 404 });
    const p0 = url.pathname.split('/');
    try {
      await ensureSchema(env);
      if (req.method === 'POST' && p0[2] === 'auth' && p0[3] === 'send') return await authSend(req, env);
      if (req.method === 'POST' && p0[2] === 'auth' && p0[3] === 'verify') return await authVerify(req, env);
    } catch (e) { return J({ ok: false, msg: 'Server error: ' + (e && e.message || e) }, 500); }
    let who; try { await ensureSchema(env); who = await authed(req, env); } catch (e) { return J({ error: 'Database belum terhubung: ' + (e && e.message || e) }, 500); }
    if (!who) return J({ error: 'Unauthorized — perlu masuk dengan kode email' }, 401);
    const parts = url.pathname.split('/');            // ['', 'api', ...]
    try {
      if (parts[2] === 'auth' && parts[3] === 'me') return J({ ok: true });
      if (parts[2] === 'records') return await records(req, env, url, parts, who);
      if (req.method === 'POST' && parts[2] === 'lock' && parts[3] === 'send') return await lockSend(req, env);
      if (req.method === 'POST' && parts[2] === 'lock' && parts[3] === 'verify') return await lockVerify(req, env, who);
      if (req.method === 'POST' && parts[2] === 'report' && parts[3] === 'send') return await reportSend(req, env);
      return J({ error: 'not found' }, 404);
    } catch (e) { return J({ error: 'Server error: ' + (e && e.message || e) }, 500); }
  }
};
