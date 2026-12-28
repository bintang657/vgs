// V Game Space - admin lisensi + API (Vercel + Upstash Redis)
const crypto = require('crypto');
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const PASS = process.env.ADMIN_PASSWORD || '';

async function db(...cmd) {
  const r = await fetch(URL_, { method: 'POST', headers: { Authorization: 'Bearer ' + TOKEN }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}
const pairs = a => Array.from({ length: (a || []).length / 2 }, (_, i) => [a[i * 2], JSON.parse(a[i * 2 + 1])]);
const get = async (h, f) => JSON.parse(await db('HGET', h, f));
const put = (h, f, v) => db('HSET', h, f, JSON.stringify(v));

async function keys() {
  let pem = await db('GET', 'priv');
  if (!pem) {
    const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    await db('SET', 'priv', k.privateKey, 'NX');
    pem = await db('GET', 'priv');
  }
  const pub = crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' }).toString('base64');
  return { pem, pub };
}

const hmac = s => crypto.createHmac('sha256', PASS).update(s).digest('hex');
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(hmac(a)), Buffer.from(hmac(b)));
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

async function form(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let s = typeof req.body === 'string' ? req.body : '';
  if (!s) for await (const c of req) s += c;
  return Object.fromEntries(new URLSearchParams(s));
}

async function check(req, res, b) {
  const ip = String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const key = String(b.key || '').slice(0, 64), id = String(b.id || '').slice(0, 64);
  const l = await get('lic', key);
  let msg = '';
  if (await db('HEXISTS', 'ip', ip)) msg = 'IP diblokir';
  else if (!l) msg = 'Lisensi tidak ditemukan';
  else if (l.ban) msg = 'Lisensi diblokir';
  else if (l.exp && l.exp < Date.now()) msg = 'Lisensi kedaluwarsa';
  else {
    const dev = Object.fromEntries(pairs(await db('HGETALL', 'dev:' + key))), old = dev[id];
    if (!old && Object.keys(dev).length >= l.max) msg = 'Batas perangkat penuh';
    else if (l.lockip && old && old.ip !== ip) msg = 'IP berbeda, minta admin reset';
    else if (!old || old.ip !== ip || Date.now() - old.seen > 60000) await put('dev:' + key, id, { ip, seen: Date.now() });
  }
  const p = Buffer.from(JSON.stringify({ ok: !msg, msg, nonce: String(b.nonce || ''), key, id, exp: l ? l.exp : 0 }));
  const { pem } = await keys();
  res.json({ p: p.toString('base64'), s: crypto.sign('sha256', p, pem).toString('base64') });
}

async function action(b) {
  const k = String(b.k || '').trim().slice(0, 64), ip = String(b.ip || '').trim();
  if (b.a === 'add') {
    const code = k || 'VGS-' + crypto.randomBytes(6).toString('hex').toUpperCase().match(/.{4}/g).join('-');
    const days = Math.max(0, Number(b.days) || 0);
    const ok = await db('HSETNX', 'lic', code, JSON.stringify({ name: String(b.name || ''), exp: days ? Date.now() + days * 864e5 : 0, max: Math.max(1, Number(b.max) || 1), lockip: !!b.lockip, ban: false, at: Date.now() }));
    return ok ? '' : 'Kode sudah ada';
  }
  if (b.a === 'banip' && ip) await put('ip', ip, Date.now());
  if (b.a === 'unbanip') await db('HDEL', 'ip', ip);
  if (b.a === 'reset' || b.a === 'del') await db('DEL', 'dev:' + k);
  if (b.a === 'del') await db('HDEL', 'lic', k);
  if (b.a === 'ban') { const l = await get('lic', k); if (l) await put('lic', k, { ...l, ban: !l.ban }); }
  return '';
}

const hidden = o => Object.entries(o).map(([n, v]) => `<input type="hidden" name="${n}" value="${esc(v)}">`).join('');
const btn = (a, label, f = {}) => `<form method="post" class="i"${a === 'del' ? ' onsubmit="return confirm(\'Hapus?\')"' : ''}>${hidden({ a, ...f })}<button>${label}</button></form> `;

async function panel() {
  const banned = pairs(await db('HGETALL', 'ip')), ips = new Set(banned.map(x => x[0]));
  const lics = pairs(await db('HGETALL', 'lic')).sort((a, b) => b[1].at - a[1].at);
  let list = banned.map(([ip]) => `<div class="c">IP diblokir: ${esc(ip)} ${btn('unbanip', 'Unban', { ip })}</div>`).join('');
  for (const [k, l] of lics) {
    const dev = pairs(await db('HGETALL', 'dev:' + k));
    const exp = l.exp ? 's/d ' + new Date(l.exp).toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' }) + ' WIB' : 'Permanen';
    list += `<div class="c"><b>${esc(k)}</b> ${esc(l.name)}<br>${l.ban ? 'DIBLOKIR' : 'Aktif'} · ${exp} · ${dev.length}/${l.max} perangkat${l.lockip ? ' · kunci IP' : ''}<br>`;
    for (const [id, v] of dev) list += `${esc(id)} · ${esc(v.ip)} · terlihat ${Math.round((Date.now() - v.seen) / 1000)} dtk lalu ${ips.has(v.ip) ? btn('unbanip', 'Unban IP', { ip: v.ip }) : btn('banip', 'Ban IP', { ip: v.ip })}<br>`;
    list += btn('ban', l.ban ? 'Unban' : 'Ban', { k }) + btn('reset', 'Reset perangkat', { k }) + btn('del', 'Hapus', { k }) + '</div>';
  }
  return `<form method="post" class="c">${hidden({ a: 'add' })}<input name="k" placeholder="Kode (kosong = otomatis)"> <input name="name" placeholder="Nama pembeli">
<input name="days" type="number" placeholder="Hari (0 = permanen)"> <input name="max" type="number" value="1" title="Jumlah perangkat">
<label><input type="checkbox" name="lockip"> Kunci IP</label> <button>Buat lisensi</button></form>
<form method="post" class="c">${hidden({ a: 'banip' })}<input name="ip" placeholder="Alamat IP"> <button>Ban IP</button></form>
<div id="list">${list}</div><div class="c">PUBLIC_KEY untuk License.java:<br><small>${(await keys()).pub}</small></div>${btn('logout', 'Keluar')}
<script>setInterval(async()=>{if(document.hidden)return;const r=await fetch('/');const d=new DOMParser().parseFromString(await r.text(),'text/html').getElementById('list');if(d)list.innerHTML=d.innerHTML},30000)</script>`;
}

const page = body => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VGS Admin</title>
<style>body{background:#0b0c10;color:#eee;font:14px system-ui;max-width:720px;margin:auto;padding:14px}
.c{background:#ffffff0d;border:1px solid #fff2;border-radius:16px;padding:12px;margin:10px 0;overflow-wrap:anywhere}
input,button{font:inherit;border-radius:10px;border:1px solid #fff3;background:#16181f;color:#eee;padding:8px;margin:3px 0}
button{background:#eee;color:#111}.i{display:inline}</style><h2>V Game Space · Lisensi</h2>${body}`;

module.exports = async (req, res) => {
  try {
    if (!URL_ || !TOKEN || PASS.length < 8) return res.status(500).send('Atur database dan ADMIN_PASSWORD (min 8 karakter), lalu Redeploy.');
    const b = req.method === 'POST' ? await form(req) : {};
    if (String(req.url).includes('api=1')) return await check(req, res, b);
    // Cegah kiriman form dari situs lain
    if (req.method === 'POST' && req.headers.origin && new URL(req.headers.origin).host !== req.headers.host) return res.status(403).end();

    const [exp, sig] = (/(?:^|; )s=([^;]+)/.exec(req.headers.cookie || '')?.[1] || '').split('.');
    let inside = !!sig && Number(exp) > Date.now() && same(sig, hmac(exp));
    const cookie = (v, age) => res.setHeader('Set-Cookie', `s=${v}; Max-Age=${age}; Path=/; HttpOnly; Secure; SameSite=Strict`);
    let err = '';
    if (b.a === 'login') {
      if (same(String(b.pw), PASS)) { const e = String(Date.now() + 864e5); cookie(e + '.' + hmac(e), 86400); inside = true; }
      else { await new Promise(r => setTimeout(r, 2000)); err = 'Kata sandi salah'; }
    } else if (inside && b.a === 'logout') { cookie('', 0); inside = false; }
    else if (inside && b.a) err = await action(b);

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.send(page(`<p>${esc(err)}</p>` + (inside ? await panel() : `<form method="post" class="c">${hidden({ a: 'login' })}<input type="password" name="pw" placeholder="Kata sandi admin"> <button>Masuk</button></form>`)));
  } catch (e) {
    console.error(e);
    res.status(500).send('Server error, cek Logs di Vercel.');
  }
};
