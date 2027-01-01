// V Game Space - admin lisensi + API (Vercel + Upstash Redis)
const crypto = require('crypto');
const zlib = require('zlib');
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

// Skrip Redis: perangkat lama selalu disimpan, perangkat baru hanya jika masih ada tempat
const REGISTER = "if redis.call('HEXISTS',KEYS[1],ARGV[1])==0 and redis.call('HLEN',KEYS[1])>=tonumber(ARGV[3]) then return 0 end redis.call('HSET',KEYS[1],ARGV[1],ARGV[2]) return 1";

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

const hmac = s => crypto.createHmac('sha256', PASS + TOKEN).update(s).digest('hex');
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

async function check(req, res, b) {
  // Hanya x-forwarded-for: dijamin di-set Vercel (IP asli pengunjung) dan tidak bisa
  // dipalsukan dari luar, sedangkan x-real-ip bisa dikirim siapa saja
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const key = String(b.key || '').slice(0, 64), id = String(b.id || '').slice(0, 64);
  const code = key.trim().toUpperCase();
  // Hash sertifikat tanda tangan APK resmi (lihat SECURITY.md di folder utama proyek).
  // Kosong = pengecekan ini dilewati (aman dipakai sebelum nilainya diisi).
  const expectSig = String(process.env.APP_SIG_SHA256 || '').trim().toLowerCase();
  const sigOk = !expectSig || same(String(b.sig || '').trim().toLowerCase(), expectSig);
  const l = sigOk ? await get('lic', code) : null;
  if (!l) {
    const who = 'bad:' + ip, n = await db('INCR', who);
    if (n === 1) await db('EXPIRE', who, 900);
    if (n > 60) return res.status(429).end();
  }
  let msg = '';
  // Pesan disamakan dengan "kode tidak terdaftar" (bukan pesan khusus) supaya orang yang
  // membongkar APK kloningan tidak langsung tahu bagian mana yang menolaknya.
  if (!sigOk) msg = 'Kode lisensi tidak terdaftar';
  else if (await db('HEXISTS', 'ip', ip)) msg = 'Alamat IP Anda diblokir';
  else if (!l) msg = 'Kode lisensi tidak terdaftar';
  else if (l.ban) msg = 'Lisensi Anda diblokir';
  else if (l.exp && l.exp < Date.now()) msg = 'Masa berlaku lisensi telah habis';
  else {
    const dev = Object.fromEntries(pairs(await db('HGETALL', 'dev:' + code))), old = Object.prototype.hasOwnProperty.call(dev, id) ? dev[id] : null;
    if (!old && Object.keys(dev).length >= l.max) msg = 'Batas perangkat sudah tercapai';
    else if (l.lockip && old && old.ip !== ip) msg = 'Alamat IP berubah. Hubungi admin.';
    else if (!old || old.ip !== ip || Date.now() - old.seen > 60000) {
      // Cek batas dan simpan dalam satu langkah, agar HP yang mendaftar bersamaan tidak melewati batas
      const saved = await db('EVAL', REGISTER, 1, 'dev:' + code, id, JSON.stringify({ ip, seen: Date.now() }), Number(l.max) || 1);
      if (!saved) msg = 'Batas perangkat sudah tercapai';
    }
  }
  const { pem, upd } = await keys();
  const p = Buffer.from(JSON.stringify({ u: upd, ok: !msg, msg, nonce: String(b.nonce || ''), key, id, exp: l ? l.exp : 0 }));
  res.json({ p: p.toString('base64'), s: crypto.sign('sha256', p, pem).toString('base64') });
}

// Baca paket, versionCode, dan versionName langsung dari AndroidManifest.xml di dalam APK
function apkInfo(apk) {
  let end = apk.length - 22;
  while (end >= 0 && apk.readUInt32LE(end) !== 0x06054b50) end--;
  let at = apk.readUInt32LE(end + 16), xml;
  for (let n = apk.readUInt16LE(end + 10); n > 0; n--) {
    const len = apk.readUInt16LE(at + 28);
    if (apk.toString('utf8', at + 46, at + 46 + len) === 'AndroidManifest.xml') {
      const size = apk.readUInt32LE(at + 20), head = apk.readUInt32LE(at + 42);
      const from = head + 30 + apk.readUInt16LE(head + 26) + apk.readUInt16LE(head + 28);
      const data = apk.subarray(from, from + size);
      xml = apk.readUInt16LE(at + 10) === 8 ? zlib.inflateRawSync(data, { maxOutputLength: 5e6 }) : data;
      break;
    }
    at += 46 + len + apk.readUInt16LE(at + 30) + apk.readUInt16LE(at + 32);
  }
  const text = [], ids = [];
  for (let p = 8; p + 8 <= xml.length;) {
    const type = xml.readUInt16LE(p), size = xml.readUInt32LE(p + 4);
    if (type === 1) { // daftar teks
      const count = xml.readUInt32LE(p + 8), utf8 = xml.readUInt32LE(p + 16) & 256, base = p + xml.readUInt32LE(p + 20);
      for (let i = 0; i < count; i++) {
        let q = base + xml.readUInt32LE(p + 28 + i * 4);
        if (utf8) {
          q += xml[q] & 128 ? 2 : 1;
          let n = xml[q++];
          if (n & 128) n = ((n & 127) << 8) | xml[q++];
          text.push(xml.toString('utf8', q, q + n));
        } else text.push(xml.toString('utf16le', q + 2, q + 2 + xml.readUInt16LE(q) * 2));
      }
    } else if (type === 0x180) for (let q = p + 8; q < p + size; q += 4) ids.push(xml.readUInt32LE(q));
    else if (type === 0x102) { // elemen pertama = <manifest>
      const out = {};
      let q = p + 16 + xml.readUInt16LE(p + 24);
      for (let n = xml.readUInt16LE(p + 28); n > 0; n--, q += xml.readUInt16LE(p + 26)) {
        const name = xml.readUInt32LE(q + 4), raw = xml.readInt32LE(q + 8), value = xml.readUInt32LE(q + 16);
        if (ids[name] === 0x0101021b) out.code = value;
        else if (ids[name] === 0x0101021c) out.name = text[raw < 0 ? value : raw];
        else if (text[name] === 'package') out.pkg = text[raw];
      }
      return out;
    }
    p += size;
  }
  throw new Error('manifest tidak ditemukan');
}

// Cukup satu tautan: APK langsung, atau halaman repo GitHub (diambil APK dari rilis terbaru)
async function publish(b) {
  const src = String(b.url || '').trim();
  if (!src.startsWith('https://')) return { err: 'Isi tautan HTTPS.' };
  let url = src, apk;
  const signal = AbortSignal.timeout(45000);
  try {
    const repo = /^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/releases(?:\/latest)?)?\/?$/.exec(src);
    if (repo) {
      const r = await fetch(`https://api.github.com/repos/${repo[1]}/${repo[2]}/releases/latest`, { signal, headers: { 'User-Agent': 'vgs-admin' } });
      if (!r.ok) return { err: 'Rilis GitHub tidak ditemukan. Repo harus publik dan sudah punya rilis.' };
      const file = ((await r.json()).assets || []).find(a => a.name.toLowerCase().endsWith('.apk'));
      if (!file) return { err: 'Rilis terbaru tidak berisi file APK.' };
      url = file.browser_download_url;
    }
    const r = await fetch(url, { signal });
    if (!r.ok) return { err: 'APK tidak bisa diunduh (HTTP ' + r.status + ').' };
    const parts = [];
    let size = 0;
    for await (const c of r.body) {
      if ((size += c.length) > 1e8) return { err: 'APK lebih dari 100 MB.' };
      parts.push(c);
    }
    apk = Buffer.concat(parts);
  } catch { return { err: 'Gagal mengunduh APK dari tautan tersebut.' }; }
  let info;
  try { info = apkInfo(apk); } catch { return { err: 'Tautan itu bukan file APK yang bisa dibaca. Pakai tautan unduh langsung.' }; }
  if (info.pkg !== 'com.vgame.space') return { err: 'Ini bukan APK V Game Space.' };
  if (!info.code) return { err: 'versionCode tidak ada di APK.' };
  const old = JSON.parse((await db('GET', 'upd')) || 'null');
  if (old && info.code < old.code) return { err: `Nomor build APK (${info.code}) lebih kecil dari yang dirilis (${old.code}). Android menolak pemasangan versi yang lebih lama.` };
  // Nama versi bebas; kosong = ikut APK
  const name = String(b.ver || '').trim().slice(0, 30) || String(info.name || info.code).slice(0, 30);
  const rel = { code: info.code, name, url, src, size: apk.length, sha: crypto.createHash('sha256').update(apk).digest('hex'), notes: String(b.notes || '').replace(/\r/g, '').trim().slice(0, 500), force: !!b.force };
  await db('SET', 'upd', JSON.stringify(rel));
  const hist = JSON.parse((await db('GET', 'hist')) || '[]');
  await db('SET', 'hist', JSON.stringify([{ name, code: rel.code, at: Date.now() }, ...hist].slice(0, 8)));
  return { ok: `Update versi ${name} sudah dirilis.` };
}

async function action(b) {
  const k = String(b.k || '').trim().slice(0, 64), ip = String(b.ip || '').trim();
  if (b.a === 'add') {
    const own = k.toUpperCase().replace(/[^A-Z0-9-]/g, '').replace(/^VGS-?/, '');
    if (own && own.replace(/-/g, '').length < 8) return { err: 'Kode khusus minimal 8 huruf/angka agar sulit ditebak.' };
    const code = own ? 'VGS-' + own : newCode();
    const days = Math.min(36500, Math.max(0, Number(String(b.daysx || '').trim() || b.days) || 0));
    const ok = await db('HSETNX', 'lic', code, JSON.stringify({ name: String(b.name || ''), exp: days ? Date.now() + days * 864e5 : 0, max: Math.max(1, Math.floor(Number(String(b.maxx || '').trim() || b.max)) || 1), lockip: !!b.lockip, ban: false, at: Date.now() }));
    return ok ? { made: code } : { err: 'Kode lisensi sudah digunakan.' };
  }
  if (b.a === 'publish') return publish(b);
  if (b.a === 'relabel') {
    const u = JSON.parse((await db('GET', 'upd')) || 'null'), name = String(b.ver || '').trim().slice(0, 30);
    if (!u || !name) return { err: 'Isi nama versi.' };
    await db('SET', 'upd', JSON.stringify({ ...u, name, notes: String(b.notes || '').replace(/\r/g, '').trim().slice(0, 500), force: !!b.force }));
    return { ok: 'Info update diperbarui.' };
  }
  if (b.a === 'edit') {
    const l = await get('lic', k);
    if (!l) return { err: 'Lisensi tidak ditemukan.' };
    const days = String(b.days || '').trim();
    const max = String(b.max || '').trim(); // kosong = batas HP tidak diubah
    const next = { ...l, name: String(b.name || '').slice(0, 60), lockip: !!b.lockip };
    if (max !== '') next.max = Math.max(1, Math.floor(Number(max)) || 1);
    if (days !== '') next.exp = Number(days) > 0 ? Date.now() + Math.min(Number(days), 36500) * 864e5 : 0;
    await put('lic', k, next);
    return { ok: 'Lisensi diperbarui.' };
  }
  if (b.a === 'extend') {
    const l = await get('lic', k);
    if (l && l.exp) await put('lic', k, { ...l, exp: Math.max(l.exp, Date.now()) + 30 * 864e5 });
  }
  if (b.a === 'unpublish') await db('DEL', 'upd');
  if (b.a === 'banip' && ip) await put('ip', ip, Date.now());
  if (b.a === 'unbanip') await db('HDEL', 'ip', ip);
  if (b.a === 'reset' || b.a === 'del') await db('DEL', 'dev:' + k);
  if (b.a === 'del') await db('HDEL', 'lic', k);
  if (b.a === 'ban') { const l = await get('lic', k); if (l) await put('lic', k, { ...l, ban: !l.ban }); }
  return { ok: 'Tersimpan.' };
}

const hidden = o => Object.entries(o).map(([n, v]) => `<input type="hidden" name="${n}" value="${esc(v)}">`).join('');
const btn = (a, label, f = {}, cls = '', ask = '') => `<form method="post"${ask ? ` data-ask="${ask}"` : ''}>${hidden({ a, ...f })}<button class="${cls}">${label}</button></form>`;
const copy = v => `<button type="button" class="ghost" data-copy="${esc(v)}">Salin</button>`;
const field = (label, attr) => `<label class="f">${label}<input ${attr}></label>`;
const tick = (name, label, on) => `<label class="check"><input type="checkbox" name="${name}"${on ? ' checked' : ''}><span>${label}</span></label>`;
const notesBox = v => `<label class="f">Catatan perubahan<textarea name="notes" maxlength="500" rows="4" placeholder="Boleh kosong. Tampil di dialog update.">${esc(v || '')}</textarea></label>`;
const date = t => new Date(t).toLocaleDateString('id-ID', { timeZone: 'Asia/Jakarta', day: 'numeric', month: 'short', year: 'numeric' });
const ago = t => { const s = Math.round((Date.now() - t) / 1000); return s < 90 ? 'Daring' : s < 3600 ? `${Math.round(s / 60)} menit lalu` : s < 86400 ? `${Math.round(s / 3600)} jam lalu` : date(t); };
const pick = (name, list, chosen) => `<div class="pick">${list.map(([v, t]) => `<label><input type="radio" name="${name}" value="${v}"${v === chosen ? ' checked' : ''}><span>${t}</span></label>`).join('')}</div>`;

// Kolom nama "admin" membantu pengelola sandi browser menyimpan dan mengisi otomatis
const login = () => `<form method="post" class="card login">${hidden({ a: 'login' })}<h2>Masuk</h2>
<label class="f">Nama pengguna<input name="user" value="admin" autocomplete="username" readonly></label>
${field('Kata sandi admin', 'type="password" name="pw" required autocomplete="current-password"')}
${tick('remember', 'Ingat saya di perangkat ini (30 hari)', true)}
<button class="full">Masuk</button><small>Saat browser menawarkan menyimpan sandi, pilih Simpan.</small></form>`;

async function panel(made, nonce) {
  const banned = pairs(await db('HGETALL', 'ip')), ips = new Set(banned.map(x => x[0]));
  const lics = pairs(await db('HGETALL', 'lic')).sort((a, b) => b[1].at - a[1].at);
  let cards = '', active = 0, online = 0;
  for (const [k, l] of lics) {
    const dev = pairs(await db('HGETALL', 'dev:' + k));
    const [state, cls, group] = l.ban ? ['Diblokir', 'bad', 'blokir'] : l.exp && l.exp < Date.now() ? ['Habis', 'warn', 'habis'] : ['Aktif', 'good', 'aktif'];
    if (group === 'aktif') active++;
    const rows = dev.map(([id, v]) => {
      if (Date.now() - v.seen < 90000) online++;
      return `<div class="row"><div><code>${esc(id)}</code><small>${esc(v.ip)} · ${ago(v.seen)}</small></div>${ips.has(v.ip) ? btn('unbanip', 'Buka IP', { ip: v.ip }, 'ghost') : btn('banip', 'Blokir IP', { ip: v.ip }, 'ghost', 'Blokir alamat IP ini?')}</div>`;
    }).join('');
    const left = l.exp ? Math.ceil((l.exp - Date.now()) / 864e5) : 0;
    const until = !l.exp ? 'Selamanya' : left > 0 ? `${left} hari lagi (${date(l.exp)})` : `Berakhir ${date(l.exp)}`;
    cards += `<article class="card item" data-s="${group}" data-q="${esc((k + ' ' + l.name).toLowerCase())}">
<div class="row"><div><b>${esc(l.name || 'Tanpa nama')}</b><code class="key">${esc(k)}</code></div><span class="tag ${cls}">${state}</span></div>
<small>${until} · HP ${dev.length}/${l.max}${l.lockip ? ' · IP terkunci' : ''}</small>
<div class="acts">${copy(k)}${l.exp ? btn('extend', '+30 hari', { k }, 'ghost') : ''}</div>
<details data-k="${esc(k)}"><summary>Kelola</summary>
<form method="post">${hidden({ a: 'edit', k })}${field('Nama pelanggan', `name="name" maxlength="60" value="${esc(l.name)}"`)}
<div class="two">${field('Batas HP', `name="max" type="number" min="1" value="${Number(l.max) || 1}"`)}${field('Sisa hari baru', 'name="days" type="number" min="0" placeholder="Tidak diubah"')}</div>
<small>Sisa hari 0 berarti selamanya.</small>${tick('lockip', 'Kunci ke alamat IP pertama', l.lockip)}<button class="full">Simpan perubahan</button></form>
<h3>Perangkat</h3>${rows || '<small>Belum ada HP.</small>'}
<div class="acts">${btn('ban', l.ban ? 'Buka blokir' : 'Blokir', { k }, 'ghost', l.ban ? '' : 'Blokir lisensi ini?')}${btn('reset', 'Reset HP', { k }, 'ghost', 'Reset semua HP?')}${btn('del', 'Hapus', { k }, 'ghost bad', 'Hapus lisensi ini secara permanen?')}</div></details></article>`;
  }
  const { pub, upd } = await keys();
  const hist = JSON.parse((await db('GET', 'hist')) || '[]');
  const stat = (n, t) => `<div class="stat"><b>${n}</b><small>${t}</small></div>`;
  const blocked = banned.map(([ip]) => `<div class="row"><code>${esc(ip)}</code>${btn('unbanip', 'Buka blokir', { ip }, 'ghost')}</div>`).join('');
  const done = made ? `<div class="card new"><small>Lisensi baru siap dikirim</small><code class="key">${esc(made)}</code><div class="acts">${copy(made)}<a class="btn" target="_blank" rel="noopener noreferrer" href="https://wa.me/?text=${encodeURIComponent('Kode lisensi V Game Space kamu: ' + made)}">Kirim lewat WhatsApp</a></div></div>` : '';

  const current = upd ? `<div class="card"><div class="row"><div><small>Sedang dirilis</small><b class="ver">${esc(upd.name)}</b><small>Build ${upd.code} · ${(upd.size / 1048576).toFixed(1)} MB${upd.force ? ' · Wajib' : ''}</small></div>${btn('unpublish', 'Tarik', {}, 'ghost bad', 'Tarik update ini?')}</div>
<details><summary>Ubah nama versi atau catatan</summary><form method="post">${hidden({ a: 'relabel' })}${field('Nama versi', `name="ver" maxlength="30" required value="${esc(upd.name)}"`)}${notesBox(upd.notes)}${tick('force', 'Wajib update', upd.force)}<button class="full">Simpan info</button></form></details></div>` : '<p class="card">Belum ada update yang dirilis. Isi tautan APK di bawah untuk memulai.</p>';

  return `<div id="stats" class="stats">${stat(lics.length, 'Lisensi')}${stat(active, 'Aktif')}${stat(online, 'HP daring')}</div>
<nav><a href="#lisensi">Lisensi</a><a href="#buat">Buat</a><a href="#update">Update</a><a href="#atur">Atur</a></nav>

<section id="lisensi"><input id="q" type="search" placeholder="Cari nama atau kode">
<div class="pick" id="filter">${[['', 'Semua'], ['aktif', 'Aktif'], ['habis', 'Habis'], ['blokir', 'Diblokir']].map(([v, t]) => `<label><input type="radio" name="s" value="${v}"${v ? '' : ' checked'}><span>${t}</span></label>`).join('')}</div>
<div id="list">${cards || '<p class="card">Belum ada lisensi. Buka tab Buat.</p>'}</div></section>

<section id="buat">${done}<form method="post" class="card">${hidden({ a: 'add' })}<h2>Buat lisensi</h2>
${field('Nama pelanggan', 'name="name" maxlength="60" placeholder="Boleh kosong"')}
<small>Masa berlaku</small>${pick('days', [['1', '1 hari'], ['7', '7 hari'], ['30', '30 hari'], ['0', 'Selamanya']], '30')}
${field('Atau jumlah hari sendiri', 'name="daysx" type="number" min="1" placeholder="Misal 45"')}
<small>Jumlah HP</small>${pick('max', [['1', '1'], ['2', '2'], ['3', '3'], ['5', '5']], '1')}
${field('Atau jumlah HP sendiri', 'name="maxx" type="number" min="1" placeholder="Misal 10"')}
<details><summary>Opsi lain</summary>${field('Kode sendiri (min. 8 karakter)', 'name="k" maxlength="40" placeholder="Acak otomatis"')}${tick('lockip', 'Kunci ke alamat IP pertama')}</details>
<button class="full">Buat lisensi</button></form></section>

<section id="update">${current}<form method="post" class="card">${hidden({ a: 'publish' })}<h2>Rilis update baru</h2>
<label class="f">Tautan APK atau repo GitHub<input name="url" type="url" required placeholder="https://github.com/nama/repo" value="${esc(upd ? upd.src || upd.url : '')}"></label>
${field('Nama versi', 'name="ver" maxlength="30" placeholder="Bebas, misal 2.0 Turbo. Kosong = ikut APK"')}
${notesBox('')}${tick('force', 'Wajib update')}<button class="full">Rilis update</button></form>
${hist.length ? `<div class="card"><h2>Riwayat rilis</h2>${hist.map(h => `<div class="row"><b>${esc(h.name)}</b><small>Build ${h.code} · ${date(h.at)}</small></div>`).join('')}</div>` : ''}</section>

<section id="atur"><form method="post" class="card">${hidden({ a: 'banip' })}<h2>Blokir IP</h2><div class="inline"><input name="ip" required placeholder="Alamat IP"><button>Blokir</button></div></form>
<div id="ips">${blocked ? `<div class="card">${blocked}</div>` : ''}</div>
<div class="card"><h2>Kunci publik aplikasi</h2><p><code>${pub}</code></p>${copy(pub)}</div>
${btn('logout', 'Keluar dari perangkat ini', {}, 'ghost full')}</section>
<script nonce="${nonce}">
const $$=s=>document.querySelectorAll(s);
const filter=()=>{const s=document.querySelector('#filter input:checked').value,t=q.value.trim().toLowerCase();$$('.item').forEach(e=>e.hidden=!e.dataset.q.includes(t)||(s&&e.dataset.s!==s))};
const show=()=>{const h=['lisensi','buat','update','atur'].includes(location.hash.slice(1))?location.hash.slice(1):'lisensi';$$('section').forEach(e=>e.hidden=e.id!==h);$$('nav a').forEach(a=>a.setAttribute('aria-current',a.hash==='#'+h?'page':'false'))};
q.oninput=filter;document.getElementById('filter').onchange=filter;addEventListener('hashchange',show);
if(location.search)history.replaceState(null,'','/'+location.hash);
show();
document.addEventListener('submit',e=>{const a=e.target.dataset.ask;if(a&&!confirm(a)){e.preventDefault();return}const b=e.target.querySelector('button.full');if(b){b.disabled=true;b.textContent='Memproses…'}});
document.addEventListener('click',async e=>{const b=e.target.closest('[data-copy]');if(!b)return;try{await navigator.clipboard.writeText(b.dataset.copy);b.textContent='Tersalin';}catch{b.textContent='Gagal menyalin';}setTimeout(()=>b.textContent='Salin',1500)});
// Segarkan daftar tiap menit, kecuali saat sedang mengelola lisensi (agar ketikan tidak hilang)
setInterval(async()=>{if(document.hidden||document.querySelector('#list details[open]'))return;const d=new DOMParser().parseFromString(await(await fetch('/')).text(),'text/html');for(const id of ['stats','list']){const n=d.getElementById(id);if(n)document.getElementById(id).innerHTML=n.innerHTML}filter()},60000);
</script>`;
}

const page = (body, inside) => `<!doctype html><html lang="id"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>V Game Space · Admin</title>
<style>*{box-sizing:border-box}body{margin:0 auto;max-width:640px;padding:0 16px 40px;background:#0a0b0d;color:#eef0f3;font:15px/1.5 system-ui}
header{padding:22px 0 14px}h1{font-size:20px;margin:0;letter-spacing:.02em}h2{font-size:16px;margin:0 0 6px}h3{font-size:14px;margin:18px 0 4px}small{display:block;color:#969ca7;font-size:13px}code{font-size:13px;overflow-wrap:anywhere}.key{display:block;font-size:15px;font-weight:700;color:#cfd4dc}
.card{background:#14161a;border:1px solid #262a31;border-radius:14px;padding:16px;margin:12px 0}.login{margin-top:12vh}.login small{margin-top:10px;text-align:center}
.stats{display:grid;grid-template-columns:repeat(3,1fr);background:#14161a;border:1px solid #262a31;border-radius:14px}.stat{padding:12px;text-align:center}.stat+.stat{border-left:1px solid #262a31}.stat b{font-size:24px}
nav{position:sticky;top:0;z-index:2;display:grid;grid-template-columns:repeat(4,1fr);background:#0a0b0d;border-bottom:1px solid #262a31;margin:8px 0 14px}nav a{color:#969ca7;text-decoration:none;text-align:center;padding:13px 4px;border-bottom:2px solid transparent;font-weight:600}nav a[aria-current=page]{color:#fff;border-color:#fff}
.f{display:block;font-size:13px;color:#b9bec7;margin:12px 0;min-width:0}.f input,.f textarea{display:block;margin-top:5px}
input,button,textarea{font:inherit;min-height:44px;border-radius:10px;border:1px solid #2f343d;background:#0f1114;color:#eef0f3;padding:9px 12px}input,textarea{width:100%}textarea{resize:vertical}input[readonly]{color:#969ca7}
.check{display:flex;gap:10px;align-items:center;margin:12px 0}.check input{width:20px;min-height:20px;margin:0;accent-color:#eef0f3}
button,.btn{background:#eef0f3;color:#0a0b0d;font-weight:600;cursor:pointer}button:disabled{opacity:.6}.full{width:100%;margin-top:12px}.ghost{background:#1b1e23;color:#eef0f3;font-size:13px}
.btn{display:inline-flex;align-items:center;min-height:44px;padding:9px 14px;border-radius:10px;font-size:13px;text-decoration:none}
.pick{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0}.pick label{flex:1;position:relative}.pick input{position:absolute;opacity:0}.pick span{display:block;text-align:center;padding:10px 6px;border:1px solid #2f343d;border-radius:10px;white-space:nowrap;font-size:14px}.pick input:checked+span{background:#eef0f3;color:#0a0b0d;font-weight:600}.pick input:focus-visible+span{outline:2px solid #fff}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;margin:8px 0}.row>div{min-width:0}.ver{font-size:22px;overflow-wrap:anywhere}.two{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.acts{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}.inline{display:flex;gap:8px}summary{cursor:pointer;font-weight:600;padding:10px 0 2px}
.tag{font-size:12px;border:1px solid;border-radius:99px;padding:2px 10px;white-space:nowrap}.bad{color:#ff8f8f!important}.good{color:#8fe0b0}.warn{color:#efc579}.new{border-color:#8fe0b0}
:focus-visible{outline:2px solid #fff;outline-offset:2px}[hidden]{display:none!important}</style>
<header><h1>V Game Space</h1><small>${inside ? 'Panel admin' : 'Manajemen lisensi'}</small></header>${body}`;

module.exports = async (req, res) => {
  try {
    if (!URL_ || !TOKEN || PASS.length < 8) return res.status(500).send('Atur database dan ADMIN_PASSWORD (min 8 karakter), lalu Redeploy.');
    const b = req.method === 'POST' ? await form(req) : {};
    if (String(req.url).includes('api=1')) return await check(req, res, b);
    // Cegah kiriman form dari situs lain
    const from = req.headers.origin;
    if (req.method === 'POST' && from && (from === 'null' || new URL(from).host !== req.headers.host)) return res.status(403).end();

    // Panel admin: tidak boleh dibingkai situs lain, hanya skrip bertanda nonce yang jalan
    const nonce = crypto.randomBytes(16).toString('base64');
    res.setHeader('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`);
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('Cache-Control', 'no-store');

    const [exp, sig] = (/(?:^|; )__Host-s=([^;]+)/.exec(req.headers.cookie || '')?.[1] || '').split('.');
    let inside = !!sig && Number(exp) > Date.now() && same(sig, hmac(exp));
    // age 0 saat masuk = cookie sesi (hilang saat browser ditutup); age -1 = hapus
    const cookie = (v, age) => res.setHeader('Set-Cookie', `__Host-s=${v};${age ? ` Max-Age=${Math.max(0, age)};` : ''} Path=/; HttpOnly; Secure; SameSite=Strict`);
    // Sesudah aksi, pindah ke halaman biasa agar muat ulang tidak mengirim form dua kali
    const go = q => { res.setHeader('Location', '/' + q); res.status(303).end(); };
    let err = '';
    if (b.a === 'login') {
      // Maksimal 5 percobaan gagal per IP tiap 15 menit. Dihitung sebelum sandi dicek agar permintaan serentak ikut terbatas
      const who = 'fail:' + String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
      const tries = await db('INCR', who);
      if (tries === 1) await db('EXPIRE', who, 900);
      if (tries > 5) err = 'Terlalu banyak percobaan. Coba lagi 15 menit lagi.';
      else if (same(String(b.pw), PASS)) { await db('DEL', who); const age = b.remember ? 30 * 86400 : 86400, e = String(Date.now() + age * 1000); cookie(e + '.' + hmac(e), b.remember ? age : 0); return go(''); }
      else { await new Promise(r => setTimeout(r, 2000)); err = 'Kata sandi tidak sesuai.'; }
    } else if (inside && b.a === 'logout') { cookie('', -1); return go(''); }
    else if (inside && b.a) {
      const out = await action(b);
      const tab = ['publish', 'relabel', 'unpublish'].includes(b.a) ? '#update' : ['banip', 'unbanip'].includes(b.a) ? '#atur' : b.a === 'add' && !out.err ? '#buat' : b.a === 'add' ? '#buat' : '#lisensi';
      return go('?' + new URLSearchParams(out) + tab);
    }

    const query = new URLSearchParams(String(req.url).split('?')[1] || '');
    if (inside) err = query.get('err') || '';
    const note = err ? `<p class="card bad" role="alert">${esc(err)}</p>` : inside && query.get('ok') ? `<p class="card good">${esc(query.get('ok'))}</p>` : '';
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(page(note + (inside ? await panel(query.get('made'), nonce) : login()), inside));
  } catch (e) {
    console.error(e);
    res.status(500).send('Server error, cek Logs di Vercel.');
  }
};
