const express = require('express');
const webpush = require('web-push');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const PASS = process.env.APP_PASSWORD;
if (!PASS) { console.error('Falta la variable APP_PASSWORD'); process.exit(1); }
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const hash = v => crypto.createHash('sha256').update(String(v)).digest();
const okPass = v => crypto.timingSafeEqual(hash(v || ''), hash(PASS));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10mb' }));

// Límite simple: 10 contraseñas incorrectas por IP cada 15 minutos
const fails = new Map();
app.use('/api', (req, res, next) => {
  const ip = req.ip, now = Date.now();
  const f = (fails.get(ip) || []).filter(t => now - t < 15 * 60 * 1000);
  if (f.length >= 10) return res.status(429).json({ error: 'Demasiados intentos' });
  if (!okPass(req.get('x-password'))) {
    f.push(now); fails.set(ip, f);
    return res.status(401).json({ error: 'Contraseña incorrecta' });
  }
  next();
});

app.get('/api/data', async (req, res) => {
  try {
    const r = await pool.query('SELECT data FROM store WHERE id = 1');
    res.json(r.rows[0] ? r.rows[0].data : {});
  } catch (e) { console.error(e); res.status(500).json({ error: 'Error de base de datos' }); }
});

app.put('/api/data', async (req, res) => {
  const d = req.body;
  if (!d || !Array.isArray(d.clients) || !Array.isArray(d.orders) || !Array.isArray(d.parts))
    return res.status(400).json({ error: 'Datos no válidos' });
  try {
    await pool.query(
      `INSERT INTO store (id, data, updated) VALUES (1, $1, now())
       ON CONFLICT (id) DO UPDATE SET data = $1, updated = now()`, [d]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Error de base de datos' }); }
});


// ---------- Tarjeta de fidelidad y avisos ----------
const GOAL = +process.env.STAMP_GOAL || 8;
const REWARD = process.env.REWARD || 'Descuento en tu próximo servicio';
let vapidPublic = '';
const ah = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Error del servidor' }); });
const okCode = c => /^[a-f0-9]{10}$/.test(String(c || ''));

async function initLoyalty() {
  await pool.query(`CREATE TABLE IF NOT EXISTS cards (code text PRIMARY KEY, name text NOT NULL, phone text, stamps int NOT NULL DEFAULT 0, created timestamptz DEFAULT now())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS subs (endpoint text PRIMARY KEY, code text, data jsonb NOT NULL)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS settings (k text PRIMARY KEY, v jsonb NOT NULL)`);
  const r = await pool.query("SELECT v FROM settings WHERE k = 'vapid'");
  let keys = r.rows[0] && r.rows[0].v;
  if (!keys) {
    keys = webpush.generateVAPIDKeys();
    await pool.query("INSERT INTO settings (k, v) VALUES ('vapid', $1)", [keys]);
  }
  vapidPublic = keys.publicKey;
  webpush.setVapidDetails(process.env.CONTACT_MAILTO || 'mailto:contacto@zorrigo.mx', keys.publicKey, keys.privateKey);
}

// Rutas públicas (las usa el cliente desde su tarjeta; el código de la tarjeta es secreto)
app.get('/manifest.webmanifest', (req, res) => {
  const c = okCode(req.query.c) ? req.query.c : '';
  res.type('application/manifest+json').json({
    name: 'ZorriGo', short_name: 'ZorriGo', lang: 'es',
    start_url: '/tarjeta.html' + (c ? '?c=' + c : ''), scope: '/',
    display: 'standalone', background_color: '#23272c', theme_color: '#23272c',
    icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png' }]
  });
});
app.get('/p/vapid', (req, res) => res.json({ key: vapidPublic }));
app.get('/p/card/:code', ah(async (req, res) => {
  if (!okCode(req.params.code)) return res.status(404).json({ error: 'No existe' });
  const c = (await pool.query('SELECT name, stamps FROM cards WHERE code = $1', [req.params.code])).rows[0];
  if (!c) return res.status(404).json({ error: 'No existe' });
  const p = (await pool.query("SELECT v FROM settings WHERE k = 'promo'")).rows[0];
  res.json({ name: c.name, stamps: c.stamps, goal: GOAL, reward: REWARD, promo: p ? p.v : null });
}));
app.post('/p/subscribe', ah(async (req, res) => {
  const { code, sub } = req.body || {};
  if (!okCode(code) || !sub || !sub.endpoint) return res.status(400).json({ error: 'Datos no válidos' });
  const c = (await pool.query('SELECT 1 FROM cards WHERE code = $1', [code])).rows[0];
  if (!c) return res.status(404).json({ error: 'No existe' });
  await pool.query('INSERT INTO subs (endpoint, code, data) VALUES ($1, $2, $3) ON CONFLICT (endpoint) DO UPDATE SET code = $2, data = $3', [sub.endpoint, code, sub]);
  res.json({ ok: true });
}));

// Rutas del taller (protegidas con la contraseña)
app.get('/api/cards', ah(async (req, res) => {
  const r = await pool.query('SELECT c.code, c.name, c.phone, c.stamps, (SELECT count(*) FROM subs s WHERE s.code = c.code)::int AS subs FROM cards c ORDER BY c.name');
  res.json({ goal: GOAL, cards: r.rows });
}));
app.post('/api/cards', ah(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 80);
  if (!name) return res.status(400).json({ error: 'Falta el nombre' });
  const code = crypto.randomBytes(5).toString('hex');
  await pool.query('INSERT INTO cards (code, name, phone) VALUES ($1, $2, $3)', [code, name, String(req.body.phone || '').slice(0, 30)]);
  res.json({ code });
}));
app.post('/api/cards/:code/stamp', ah(async (req, res) => {
  const d = Number(req.body.delta) === -1 ? -1 : 1;
  const r = await pool.query('UPDATE cards SET stamps = GREATEST(0, LEAST($2::int, stamps + $3::int)) WHERE code = $1 RETURNING stamps', [req.params.code, GOAL, d]);
  res.json({ stamps: r.rows[0] ? r.rows[0].stamps : null });
}));
app.post('/api/cards/:code/redeem', ah(async (req, res) => {
  await pool.query('UPDATE cards SET stamps = 0 WHERE code = $1 AND stamps >= $2::int', [req.params.code, GOAL]);
  res.json({ ok: true });
}));
app.delete('/api/cards/:code', ah(async (req, res) => {
  await pool.query('DELETE FROM subs WHERE code = $1', [req.params.code]);
  await pool.query('DELETE FROM cards WHERE code = $1', [req.params.code]);
  res.json({ ok: true });
}));
app.post('/api/promo', ah(async (req, res) => {
  const title = String(req.body.title || '').trim().slice(0, 60);
  const body = String(req.body.body || '').trim().slice(0, 200);
  if (!title || !body) return res.status(400).json({ error: 'Falta título o mensaje' });
  await pool.query("INSERT INTO settings (k, v) VALUES ('promo', $1) ON CONFLICT (k) DO UPDATE SET v = $1", [{ title, body, date: new Date().toISOString().slice(0, 10) }]);
  const subs = (await pool.query('SELECT endpoint, data FROM subs')).rows;
  const payload = JSON.stringify({ title, body });
  let sent = 0, removed = 0;
  await Promise.all(subs.map(async s => {
    try { await webpush.sendNotification(s.data, payload); sent++; }
    catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) { removed++; await pool.query('DELETE FROM subs WHERE endpoint = $1', [s.endpoint]); }
      else console.error('push', e.statusCode || e.message);
    }
  }));
  res.json({ sent, removed, total: subs.length });
}));

app.use(express.static(path.join(__dirname, 'public')));

(async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS store (
    id int PRIMARY KEY, data jsonb NOT NULL, updated timestamptz DEFAULT now())`);
  await initLoyalty();
  app.listen(process.env.PORT || 3000, () => console.log('ZorriGo listo'));
})().catch(e => { console.error(e); process.exit(1); });
