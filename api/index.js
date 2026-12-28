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
  let [pem, upd] = await db('MGET', 'priv', 'upd');
  if (!pem) {
    const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    await db('SET', 'priv', k.privateKey, 'NX');
    pem = await db('GET', 'priv');
  }
  const pub = crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' }).toString('base64');
  return { pem, pub, upd: upd ? JSON.parse(upd) : null };
}

const hmac = s => crypto.createHmac('sha256', PASS).update(s).digest('hex');
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(hmac(a)), Buffer.from(hmac(b)));
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

// Kode acak VGS-XXXX-XXXX-XXXX, tanpa karakter yang mirip (0/O, 1/I/L)
const ABC = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const newCode = () => 'VGS' + Array.from({ length: 3 }, () => '-' + Array.from({ length: 4 }, () => ABC[crypto.randomInt(ABC.length)]).join('')).join('');

async function form(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let s = typeof req.body === 'string' ? req.body : '';
  if (!s) for await (const c of req) s += c;
  return Object.fromEntries(new URLSearchParams(s));
}

// File inject diambil dari repo GitHub PRIVAT; token hanya ada di server
const gh = async (path, accept = 'application/vnd.github+json') => {
  const r = await fetch(`https://api.github.com/repos/${process.env.GH_REPO}/${path}`, { headers: { Authorization: 'Bearer ' + process.env.GH_TOKEN, Accept: accept, 'User-Agent': 'vgs' } });
  if (!r.ok) throw new Error('GitHub ' + r.status);
  return r.json();
};
const injectPath = p => /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+\//.test(p) && !p.split('/').includes('..');
const listFiles = async () => (await gh('git/trees/HEAD?recursive=1')).tree.filter(f => f.type === 'blob' && injectPath(f.path)).map(({ path, sha, size }) => ({ path, sha, size }));

async function check(req, res, b) {
  const ip = String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const key = String(b.key || '').slice(0, 64), id = String(b.id || '').slice(0, 64);
  const code = key.trim().toUpperCase();
  const l = await get('lic', code);
  let msg = '';
  if (await db('HEXISTS', 'ip', ip)) msg = 'Alamat IP Anda diblokir';
  else if (!l) msg = 'Kode lisensi tidak terdaftar';
  else if (l.ban) msg = 'Lisensi Anda diblokir';
  else if (l.exp && l.exp < Date.now()) msg = 'Masa berlaku lisensi telah habis';
  else {
    const dev = Object.fromEntries(pairs(await db('HGETALL', 'dev:' + code))), old = dev[id];
    if (!old && Object.keys(dev).length >= l.max) msg = 'Batas perangkat sudah tercapai';
    else if (l.lockip && old && old.ip !== ip) msg = 'Alamat IP berubah. Hubungi admin.';
    else if (!old || old.ip !== ip || Date.now() - old.seen > 60000) await put('dev:' + code, id, { ip, seen: Date.now() });
  }
  if (b.file) {
    const f = String(b.file);
    if (msg || !injectPath(f)) return res.status(403).end();
    const info = await gh('contents/' + f.split('/').map(encodeURIComponent).join('/'), 'application/vnd.github.object+json');
    res.setHeader('Location', info.download_url);
    return res.status(302).end();
  }
  const files = b.files && !msg ? await listFiles() : undefined;
  const { pem, upd } = await keys();
  const p = Buffer.from(JSON.stringify({ u: upd, ok: !msg, msg, files, nonce: String(b.nonce || ''), key, id, exp: l ? l.exp : 0 }));
  res.json({ p: p.toString('base64'), s: crypto.sign('sha256', p, pem).toString('base64') });
}

// Unduh APK sekali untuk menghitung ukuran dan SHA-256 yang dicocokkan aplikasi
async function publish(b) {
  const code = Number(b.code), name = String(b.vname || '').trim().slice(0, 20), url = String(b.url || '').trim();
  if (!Number.isInteger(code) || code < 1 || !name || !url.startsWith('https://')) return 'Isi kode versi, nama versi, dan tautan HTTPS.';
  const sha = crypto.createHash('sha256');
  let size = 0, head = '';
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(8000) });
    if (!r.ok) return 'Tautan APK tidak bisa diunduh (HTTP ' + r.status + ').';
    for await (const c of r.body) {
      if (!head) head = Buffer.from(c).toString('latin1', 0, 2);
      if ((size += c.length) > 1e8) return 'APK lebih dari 100 MB.';
      sha.update(c);
    }
  } catch { return 'Gagal mengunduh APK dari tautan tersebut.'; }
  if (head !== 'PK') return 'Tautan itu bukan file APK. Pakai tautan unduh langsung.';
  await db('SET', 'upd', JSON.stringify({ code, name, url, size, sha: sha.digest('hex'), notes: String(b.notes || '').slice(0, 500), force: !!b.force }));
  return '';
}

async function action(b) {
  const k = String(b.k || '').trim().slice(0, 64), ip = String(b.ip || '').trim();
  if (b.a === 'add') {
    const own = k.toUpperCase().replace(/[^A-Z0-9-]/g, '').replace(/^VGS-?/, '');
    const code = own ? 'VGS-' + own : newCode();
    const days = Math.max(0, Number(b.days) || 0);
    const ok = await db('HSETNX', 'lic', code, JSON.stringify({ name: String(b.name || ''), exp: days ? Date.now() + days * 864e5 : 0, max: Math.max(1, Number(b.max) || 1), lockip: !!b.lockip, ban: false, at: Date.now() }));
    return ok ? '' : 'Kode lisensi sudah digunakan.';
  }
  if (b.a === 'publish') return publish(b);
  if (b.a === 'unpublish') await db('DEL', 'upd');
  if (b.a === 'banip' && ip) await put('ip', ip, Date.now());
  if (b.a === 'unbanip') await db('HDEL', 'ip', ip);
  if (b.a === 'reset' || b.a === 'del') await db('DEL', 'dev:' + k);
  if (b.a === 'del') await db('HDEL', 'lic', k);
  if (b.a === 'ban') { const l = await get('lic', k); if (l) await put('lic', k, { ...l, ban: !l.ban }); }
  return '';
}

const hidden = o => Object.entries(o).map(([n, v]) => `<input type="hidden" name="${n}" value="${esc(v)}">`).join('');
const btn = (a, label, f = {}, cls = '', ask = '') => `<form method="post"${ask ? ` onsubmit="return confirm('${ask}')"` : ''}>${hidden({ a, ...f })}<button class="${cls}">${label}</button></form>`;
const copy = v => `<button type="button" class="ghost" data-copy="${esc(v)}">Salin</button>`;
const field = (label, attr) => `<label>${label}<input ${attr}></label>`;
const date = t => new Date(t).toLocaleDateString('id-ID', { timeZone: 'Asia/Jakarta', day: 'numeric', month: 'short', year: 'numeric' });
const ago = t => { const s = Math.round((Date.now() - t) / 1000); return s < 90 ? 'Daring' : s < 3600 ? `${Math.round(s / 60)} menit lalu` : s < 86400 ? `${Math.round(s / 3600)} jam lalu` : date(t); };

async function panel() {
  const banned = pairs(await db('HGETALL', 'ip')), ips = new Set(banned.map(x => x[0]));
  const lics = pairs(await db('HGETALL', 'lic')).sort((a, b) => b[1].at - a[1].at);
  let cards = '', active = 0, online = 0;
  for (const [k, l] of lics) {
    const dev = pairs(await db('HGETALL', 'dev:' + k));
    const [state, cls] = l.ban ? ['Diblokir', 'bad'] : l.exp && l.exp < Date.now() ? ['Kedaluwarsa', 'warn'] : ['Aktif', 'good'];
    if (state === 'Aktif') active++;
    const rows = dev.map(([id, v]) => {
      if (Date.now() - v.seen < 90000) online++;
      return `<div class="row"><div><code>${esc(id)}</code><small>${esc(v.ip)} · ${ago(v.seen)}</small></div>${ips.has(v.ip) ? btn('unbanip', 'Buka blokir IP', { ip: v.ip }, 'ghost') : btn('banip', 'Blokir IP', { ip: v.ip }, 'ghost', 'Blokir alamat IP ini?')}</div>`;
    }).join('');
    cards += `<article class="card item" data-q="${esc((k + ' ' + l.name).toLowerCase())}">
<div class="row"><div><code class="key">${esc(k)}</code><small>${esc(l.name || 'Tanpa nama')}</small></div><span class="tag ${cls}">${state}</span></div>
<small>Berlaku: ${l.exp ? 'sampai ' + date(l.exp) : 'selamanya'} · Perangkat: ${dev.length}/${l.max}${l.lockip ? ' · IP terkunci' : ''}</small>${rows}
<div class="acts">${copy(k)}${btn('ban', l.ban ? 'Buka blokir' : 'Blokir', { k }, 'ghost', l.ban ? '' : 'Blokir lisensi ini?')}${btn('reset', 'Reset perangkat', { k }, 'ghost', 'Reset semua perangkat?')}${btn('del', 'Hapus', { k }, 'ghost bad', 'Hapus lisensi ini secara permanen?')}</div></article>`;
  }
  const { pub, upd } = await keys();
  const stat = (n, t) => `<div class="card stat"><b>${n}</b><small>${t}</small></div>`;
  const blocked = banned.map(([ip]) => `<div class="row"><code>${esc(ip)}</code>${btn('unbanip', 'Buka blokir', { ip }, 'ghost')}</div>`).join('');
  return `<div id="stats" class="stats">${stat(lics.length, 'Total lisensi')}${stat(active, 'Aktif')}${stat(online, 'Perangkat daring')}${stat(banned.length, 'IP diblokir')}</div>
<h2>Buat lisensi</h2><form method="post" class="card grid">${hidden({ a: 'add' })}
${field('Kode khusus (opsional)', 'name="k" maxlength="40" placeholder="Acak otomatis: VGS-…"')}${field('Nama pelanggan', 'name="name" placeholder="Opsional"')}
${field('Masa berlaku (hari)', 'name="days" type="number" min="0" value="30"')}${field('Batas perangkat', 'name="max" type="number" min="1" value="1"')}
<small class="wide">Isi masa berlaku 0 untuk lisensi permanen.</small>
<label class="check wide"><input type="checkbox" name="lockip"> Kunci ke alamat IP pertama</label><button class="wide">Buat lisensi</button></form>
<h2>Daftar lisensi</h2><input id="q" type="search" placeholder="Cari kode atau nama pelanggan">
<div id="list">${cards || '<p class="card">Belum ada lisensi.</p>'}</div>
<h2>Pemblokiran IP</h2><form method="post" class="card inline">${hidden({ a: 'banip' })}<input name="ip" required placeholder="Alamat IP"><button>Blokir</button></form>
<div id="ips">${blocked ? `<div class="card">${blocked}</div>` : ''}</div>
<h2>Update aplikasi</h2>
<div class="card">${upd ? `<div class="row"><div><b>Versi ${esc(upd.name)} (${upd.code})</b><small>${(upd.size / 1048576).toFixed(1)} MB${upd.force ? ' · Wajib' : ''}</small></div>${btn('unpublish', 'Tarik', {}, 'ghost bad', 'Tarik update ini?')}</div>` : '<small>Belum ada update yang dirilis.</small>'}</div>
<form method="post" class="card grid">${hidden({ a: 'publish' })}
${field('Kode versi (versionCode)', 'name="code" type="number" min="1" required')}${field('Nama versi', 'name="vname" required placeholder="1.03"')}
<div class="wide">${field('Tautan unduh langsung APK', 'name="url" type="url" required placeholder="https://github.com/…/releases/download/…/app.apk"')}</div>
<div class="wide">${field('Catatan (opsional)', 'name="notes" maxlength="500"')}</div>
<label class="check wide"><input type="checkbox" name="force"> Wajib update</label><button class="wide">Rilis update</button></form>
<details class="card"><summary>Kunci publik aplikasi</summary><p><small>Tempel pada PUBLIC_KEY di License.java.</small></p><code>${pub}</code><p>${copy(pub)}</p></details>
${btn('logout', 'Keluar', {}, 'ghost')}
<script>
const filter=()=>document.querySelectorAll('.item').forEach(e=>e.hidden=!e.dataset.q.includes(q.value.trim().toLowerCase()));
q.oninput=filter;
document.addEventListener('click',async e=>{const b=e.target.closest('[data-copy]');if(!b)return;try{await navigator.clipboard.writeText(b.dataset.copy);b.textContent='Tersalin';}catch{b.textContent='Gagal menyalin';}setTimeout(()=>b.textContent='Salin',1500)});
setInterval(async()=>{if(document.hidden)return;const d=new DOMParser().parseFromString(await(await fetch('/')).text(),'text/html');for(const id of ['stats','list','ips']){const n=d.getElementById(id);if(n)document.getElementById(id).innerHTML=n.innerHTML}filter()},30000);
</script>`;
}

const page = body => `<!doctype html><html lang="id"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>V Game Space · Manajemen Lisensi</title>
<style>*{box-sizing:border-box}body{margin:0 auto;max-width:680px;padding:20px 16px 40px;background:radial-gradient(circle at top,#22252e,#0a0b0e 60%) fixed #0a0b0e;color:#f2f3f5;font:15px/1.5 system-ui}
h1{font-size:22px;margin:0}h2{font-size:16px;margin:28px 0 8px}small{display:block;color:#9aa0ab}code{font-size:13px;overflow-wrap:anywhere}.key{font-size:15px;font-weight:700}
.card{background:#ffffff0b;border:1px solid #ffffff1f;border-radius:18px;padding:16px;margin:10px 0}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:16px}.stat{margin:0}.stat b{font-size:24px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.wide{grid-column:1/-1}label{display:block;font-size:13px;min-width:0}
input,button{font:inherit;min-height:44px;border-radius:12px;border:1px solid #ffffff26;background:#14161c;color:inherit;padding:9px 12px}
input{width:100%}label input{margin-top:4px}.check{display:flex;gap:8px;align-items:center}.check input{width:20px;min-height:20px;margin:0}
button{background:#f2f3f5;color:#101116;font-weight:600;cursor:pointer}button:active{transform:scale(.97)}.ghost{background:#ffffff0d;color:#f2f3f5;font-size:13px}
:focus-visible{outline:2px solid #fff;outline-offset:2px}.bad{color:#ff8f8f!important}.good{color:#86e3ab}.warn{color:#f5c772}
.tag{font-size:12px;border:1px solid;border-radius:99px;padding:2px 10px;white-space:nowrap}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;margin:8px 0}.row>div{min-width:0}
.acts{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}.inline{display:flex;gap:8px}summary{cursor:pointer;font-weight:600}[hidden]{display:none!important}</style>
<header><h1>V Game Space</h1><small>Manajemen lisensi</small></header>${body}`;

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
      else { await new Promise(r => setTimeout(r, 2000)); err = 'Kata sandi tidak sesuai.'; }
    } else if (inside && b.a === 'logout') { cookie('', 0); inside = false; }
    else if (inside && b.a) err = await action(b);

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.send(page((err ? `<p class="card bad" role="alert">${esc(err)}</p>` : '') + (inside ? await panel() : `<form method="post" class="card grid">${hidden({ a: 'login' })}<label class="wide">Kata sandi admin<input type="password" name="pw" required autocomplete="current-password"></label><button class="wide">Masuk</button></form>`)));
  } catch (e) {
    console.error(e);
    res.status(500).send('Server error, cek Logs di Vercel.');
  }
};
