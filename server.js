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
app.use('/p/order', express.json({ limit: '8kb' }));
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
    const r = await pool.query('SELECT data, revision FROM store WHERE id = 1');
    res.set('X-Store-Revision', r.rows[0] ? String(r.rows[0].revision) : '0');
    res.json(r.rows[0] ? r.rows[0].data : {});
  } catch (e) { console.error(e); res.status(500).json({ error: 'Error de base de datos' }); }
});

app.put('/api/data', async (req, res) => {
  const d = req.body;
  if (!d || !Array.isArray(d.clients) || !Array.isArray(d.orders) || !Array.isArray(d.parts))
    return res.status(400).json({ error: 'Datos no válidos' });
  const stages = ['Recibida', 'En proceso', 'Lista', 'Entregada'];
  const object = value => value && typeof value === 'object' && !Array.isArray(value);
  if (d.checklistTemplate !== undefined && (!object(d.checklistTemplate) || !stages.every(stage => Array.isArray(d.checklistTemplate[stage]) && d.checklistTemplate[stage].length <= 40 && d.checklistTemplate[stage].every(text => typeof text === 'string' && text.length <= 200))))
    return res.status(400).json({ error: 'Plantilla de checklist no válida' });
  if (d.orders.some(order => order && order.stageChecklist !== undefined && (!object(order.stageChecklist) || !stages.every(stage => Array.isArray(order.stageChecklist[stage]) && order.stageChecklist[stage].every(item => object(item) && typeof item.text === 'string' && (item.checkedAt === null || typeof item.checkedAt === 'string'))))))
    return res.status(400).json({ error: 'Checklist de orden no válido' });
  const revision = req.get('x-store-revision');
  if (typeof revision !== 'string' || !/^(0|[1-9]\d{0,17})$/.test(revision)) return res.status(428).json({ error: 'Recarga los datos antes de guardar' });
  try {
    let result = await pool.query('UPDATE store SET data = $1, revision = revision + 1, updated = now() WHERE id = 1 AND revision = $2::bigint RETURNING revision', [d, revision]);
    if (!result.rows.length && revision === '0') result = await pool.query('INSERT INTO store (id, data, revision, updated) VALUES (1, $1, 1, now()) ON CONFLICT (id) DO NOTHING RETURNING revision', [d]);
    if (!result.rows.length) return res.status(409).json({ error: 'Otra persona guardó cambios. Conserva tu borrador y recarga antes de volver a aplicar.' });
    res.json({ ok: true, revision: String(result.rows[0].revision) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Error de base de datos' }); }
});


// ---------- Tarjeta de fidelidad y avisos ----------
const GOAL = 10;
const REWARD = 'Cambio de aceite, bujía, balatas delantera y trasera y lavado de carburador, incluyendo refacciones y mano de obra';
let vapidPublic = '';
const ah = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Error del servidor' }); });
const okCode = c => /^[a-f0-9]{10}$/.test(String(c || ''));

async function initLoyalty() {
  await pool.query(`CREATE TABLE IF NOT EXISTS cards (code text PRIMARY KEY, name text NOT NULL, phone text, stamps int NOT NULL DEFAULT 0, created timestamptz DEFAULT now())`);
  await pool.query('ALTER TABLE cards ADD COLUMN IF NOT EXISTS client_id text');
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS cards_client_id_unique ON cards (client_id) WHERE client_id IS NOT NULL');
  await pool.query(`CREATE TABLE IF NOT EXISTS loyalty_events (id bigserial PRIMARY KEY, card_code text NOT NULL REFERENCES cards(code), client_id text NOT NULL, order_id text UNIQUE, kind text NOT NULL CHECK (kind IN ('stamp', 'redeem')), created timestamptz NOT NULL DEFAULT now())`);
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

function validLogo(value) {
  if (value === '') return true;
  if (typeof value !== 'string' || value.length > 90000) return false;
  const match = /^data:image\/(png|jpeg);base64,([A-Za-z0-9+/]+={0,2})$/.exec(value);
  if (!match) return false;
  const bytes = Buffer.from(match[2], 'base64');
  if (bytes.length > 65536 || bytes.toString('base64') !== match[2]) return false;
  let width = 0, height = 0;
  if (match[1] === 'png') {
    if (bytes.length < 45 || !bytes.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10])) || bytes.readUInt32BE(8) !== 13 || bytes.toString('ascii', 12, 16) !== 'IHDR' || bytes.toString('ascii', bytes.length - 8, bytes.length - 4) !== 'IEND') return false;
    width = bytes.readUInt32BE(16); height = bytes.readUInt32BE(20);
  } else {
    if (bytes.length < 12 || bytes[0] !== 255 || bytes[1] !== 216 || bytes[bytes.length - 2] !== 255 || bytes[bytes.length - 1] !== 217) return false;
    let pos = 2;
    while (pos + 4 <= bytes.length) {
      if (bytes[pos++] !== 255) return false;
      while (bytes[pos] === 255) pos++;
      const marker = bytes[pos++];
      if (marker === 218 || marker === 217) break;
      if (marker === 1 || (marker >= 208 && marker <= 215)) continue;
      if (pos + 2 > bytes.length) return false;
      const size = bytes.readUInt16BE(pos);
      if (size < 2 || pos + size > bytes.length) return false;
      if ([192,193,194,195,197,198,199,201,202,203,205,206,207].includes(marker)) {
        if (size < 8) return false;
        height = bytes.readUInt16BE(pos + 3); width = bytes.readUInt16BE(pos + 5);
        break;
      }
      pos += size;
    }
  }
  return width > 0 && height > 0 && width <= 1024 && height <= 1024;
}
function businessData(value) {
  const data = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  return { name: typeof data.name === 'string' ? data.name.trim().slice(0, 80) || 'ZorriGo' : 'ZorriGo', phone: typeof data.phone === 'string' ? data.phone.slice(0, 40) : '', address: typeof data.address === 'string' ? data.address.slice(0, 200) : '', hours: typeof data.hours === 'string' ? data.hours.slice(0, 200) : '', logo: validLogo(data.logo || '') ? data.logo || '' : '' };
}
app.get('/api/business', ah(async (req, res) => {
  const result = await pool.query("SELECT v FROM settings WHERE k = 'business'");
  res.json(businessData(result.rows[0]?.v));
}));
app.put('/api/business', ah(async (req, res) => {
  const value = req.body;
  if (!value || typeof value !== 'object' || Array.isArray(value) || !['name','phone','address','hours','logo'].every(k => typeof value[k] === 'string') || !value.name.trim() || value.name.length > 80 || value.phone.length > 40 || value.address.length > 200 || value.hours.length > 200 || !validLogo(value.logo)) return res.status(400).json({ error: 'Datos o logotipo no válidos' });
  const data = businessData(value);
  await pool.query("INSERT INTO settings (k, v) VALUES ('business', $1) ON CONFLICT (k) DO UPDATE SET v = $1", [data]);
  res.json(data);
}));
app.get('/p/business', ah(async (req, res) => {
  const result = await pool.query("SELECT v FROM settings WHERE k = 'business'");
  const data = businessData(result.rows[0]?.v);
  res.json({ name: data.name, logo: data.logo });
}));

const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;
const checksum = value => crypto.createHmac('sha256', process.env.BACKUP_INTEGRITY_KEY || PASS).update(JSON.stringify(canonical(value))).digest('hex');
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const validDate = value => typeof value === 'string' && Number.isFinite(Date.parse(value));
function validateBackup(file) {
  if (!plain(file) || file.format !== 'zorrigo-taller-fidelidad' || file.version !== 1 || !validDate(file.exported_at) || typeof file.checksum !== 'string' || !/^[a-f0-9]{64}$/.test(file.checksum)) return false;
  const { checksum: digest, ...payload } = file;
  if (checksum(payload) !== digest || !plain(file.store) || !['clients','orders','parts'].every(key => Array.isArray(file.store[key]) && file.store[key].every(plain)) || !['services','promotions'].every(key => file.store[key] === undefined || (Array.isArray(file.store[key]) && file.store[key].every(plain))) || !Array.isArray(file.cards) || !Array.isArray(file.loyalty_events) || !plain(file.business)) return false;
  const b = file.business;
  if (!['name','phone','address','hours','logo'].every(key => typeof b[key] === 'string') || !b.name.trim() || b.name.length > 80 || b.phone.length > 40 || b.address.length > 200 || b.hours.length > 200 || !validLogo(b.logo)) return false;
  const codes = new Set(), clients = new Set();
  for (const card of file.cards) {
    if (!plain(card) || !okCode(card.code) || codes.has(card.code) || typeof card.name !== 'string' || (card.phone !== null && typeof card.phone !== 'string') || !Number.isInteger(card.stamps) || card.stamps < 0 || card.stamps > 2147483647 || (card.created !== null && !validDate(card.created)) || (card.client_id !== null && (typeof card.client_id !== 'string' || !card.client_id || clients.has(card.client_id)))) return false;
    codes.add(card.code); if (card.client_id !== null) clients.add(card.client_id);
  }
  const ids = new Set(), orders = new Set();
  for (const event of file.loyalty_events) {
    const id = String(event?.id || '');
    if (!plain(event) || !/^[1-9]\d{0,18}$/.test(id) || BigInt(id) > 9223372036854775807n || ids.has(id) || !codes.has(event.card_code) || typeof event.client_id !== 'string' || !event.client_id || !['stamp','redeem'].includes(event.kind) || !validDate(event.created) || (event.order_id !== null && (typeof event.order_id !== 'string' || !event.order_id || orders.has(event.order_id)))) return false;
    ids.add(id); if (event.order_id !== null) orders.add(event.order_id);
  }
  if ((file.order_access === undefined) !== (file.order_surveys === undefined)) return false;
  if (file.order_access !== undefined) {
    if (!Array.isArray(file.order_access) || !Array.isArray(file.order_surveys)) return false;
    const accessIds = new Set(), tokens = new Set(), surveyIds = new Set();
    for (const item of file.order_access) {
      if (!plain(item) || typeof item.order_id !== 'string' || !item.order_id || accessIds.has(item.order_id) || typeof item.token !== 'string' || !/^[a-f0-9]{64}$/.test(item.token) || tokens.has(item.token)) return false;
      accessIds.add(item.order_id); tokens.add(item.token);
    }
    for (const item of file.order_surveys) {
      if (!plain(item) || typeof item.order_id !== 'string' || !item.order_id || surveyIds.has(item.order_id) || !Number.isInteger(item.rating) || item.rating < 1 || item.rating > 5 || typeof item.comment !== 'string' || item.comment.length > 500 || !validDate(item.created)) return false;
      surveyIds.add(item.order_id);
    }
  }
  return true;
}
async function lockRestore(conn) { await conn.query('LOCK TABLE store, cards, loyalty_events, settings, order_access, order_surveys IN ACCESS EXCLUSIVE MODE'); }
async function restoreState(conn) {
  const store = await conn.query('SELECT data, revision FROM store WHERE id = 1');
  const cards = await conn.query('SELECT code, name, phone, stamps, created, client_id FROM cards ORDER BY code');
  const events = await conn.query('SELECT id, card_code, client_id, order_id, kind, created FROM loyalty_events ORDER BY id');
  const business = await conn.query("SELECT v FROM settings WHERE k = 'business'");
  const access = await conn.query('SELECT order_id, token FROM order_access ORDER BY order_id');
  const surveys = await conn.query('SELECT order_id, rating, comment, created FROM order_surveys ORDER BY order_id');
  return JSON.parse(JSON.stringify({ store: store.rows[0]?.data ?? null, revision: String(store.rows[0]?.revision ?? '0'), cards: cards.rows, loyalty_events: events.rows, business: business.rows[0]?.v ?? null, order_access: access.rows, order_surveys: surveys.rows }));
}
async function writeRestoreState(conn, state) {
  await conn.query('DELETE FROM loyalty_events');
  await conn.query('DELETE FROM cards');
  await conn.query('INSERT INTO cards (code, name, phone, stamps, created, client_id) SELECT code, name, phone, stamps, created, client_id FROM jsonb_to_recordset($1::jsonb) AS x(code text, name text, phone text, stamps int, created timestamptz, client_id text)', [JSON.stringify(state.cards)]);
  await conn.query('INSERT INTO loyalty_events (id, card_code, client_id, order_id, kind, created) SELECT id, card_code, client_id, order_id, kind, created FROM jsonb_to_recordset($1::jsonb) AS x(id bigint, card_code text, client_id text, order_id text, kind text, created timestamptz)', [JSON.stringify(state.loyalty_events)]);
  if (state.business === null) await conn.query("DELETE FROM settings WHERE k = 'business'");
  else await conn.query("INSERT INTO settings (k, v) VALUES ('business', $1) ON CONFLICT (k) DO UPDATE SET v = $1", [state.business]);
  if (state.order_access !== undefined && state.order_surveys !== undefined) {
    await conn.query('DELETE FROM order_access');
    await conn.query('DELETE FROM order_surveys');
    await conn.query('INSERT INTO order_access (order_id, token) SELECT order_id, token FROM jsonb_to_recordset($1::jsonb) AS x(order_id text, token text)', [JSON.stringify(state.order_access)]);
    await conn.query('INSERT INTO order_surveys (order_id, rating, comment, created) SELECT order_id, rating, comment, created FROM jsonb_to_recordset($1::jsonb) AS x(order_id text, rating int, comment text, created timestamptz)', [JSON.stringify(state.order_surveys)]);
  }
  const store = state.store ?? {clients:[],orders:[],parts:[],services:[],promotions:[]};
  const result = await conn.query('INSERT INTO store (id, data, revision, updated) VALUES (1, $1, 1, now()) ON CONFLICT (id) DO UPDATE SET data = $1, revision = store.revision + 1, updated = now() RETURNING revision', [store]);
  await conn.query("SELECT setval(pg_get_serial_sequence('loyalty_events', 'id'), GREATEST((SELECT last_value FROM loyalty_events_id_seq), COALESCE((SELECT MAX(id) FROM loyalty_events), 1)), true)");
  return String(result.rows[0].revision);
}
app.get('/api/backup', ah(async (req, res) => {
  const conn = await pool.connect();
  let snapshot;
  try {
    await conn.query('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
    const store = await conn.query('SELECT data, transaction_timestamp() AS exported_at FROM store WHERE id = 1');
    if (store.rows.length !== 1 || !store.rows[0].data || !Array.isArray(store.rows[0].data.clients) || !Array.isArray(store.rows[0].data.orders) || !Array.isArray(store.rows[0].data.parts)) throw new Error('Datos del taller no disponibles');
    const cards = await conn.query('SELECT code, name, phone, stamps, created, client_id FROM cards ORDER BY code');
    const events = await conn.query('SELECT id, card_code, client_id, order_id, kind, created FROM loyalty_events ORDER BY id');
    const business = await conn.query("SELECT v FROM settings WHERE k = 'business'");
    const access = await conn.query('SELECT order_id, token FROM order_access ORDER BY order_id');
    const surveys = await conn.query('SELECT order_id, rating, comment, created FROM order_surveys ORDER BY order_id');
    snapshot = { format: 'zorrigo-taller-fidelidad', version: 1, exported_at: store.rows[0].exported_at, store: store.rows[0].data, cards: cards.rows, loyalty_events: events.rows, business: businessData(business.rows[0]?.v), order_access: access.rows, order_surveys: surveys.rows };
    await conn.query('COMMIT');
  } catch (e) {
    await conn.query('ROLLBACK');
    throw e;
  } finally { conn.release(); }
  const payload = JSON.parse(JSON.stringify(snapshot));
  res.set('Cache-Control', 'no-store');
  res.json({ ...payload, checksum: checksum(payload) });
}));

app.post('/api/backup/validate', ah(async (req, res) => {
  const file = req.body?.backup;
  if (!validateBackup(file)) return res.status(400).json({ error: 'Respaldo incompleto, alterado o sin firma verificable' });
  return transaction(res, async conn => {
    await lockRestore(conn);
    const guard = checksum(await restoreState(conn));
    return { exported_at: file.exported_at, clients: file.store.clients.length, orders: file.store.orders.length, cards: file.cards.length, events: file.loyalty_events.length, guard };
  });
}));
app.post('/api/restore', ah(async (req, res) => {
  const { backup, confirmation, revision, guard } = req.body || {};
  if (confirmation !== 'RESTAURAR' || !/^(0|[1-9]\d{0,17})$/.test(String(revision ?? '')) || typeof guard !== 'string' || !/^[a-f0-9]{64}$/.test(guard) || !validateBackup(backup)) return res.status(400).json({ error: 'Respaldo o confirmación no válidos' });
  return transaction(res, async conn => {
    await lockRestore(conn);
    const before = await restoreState(conn);
    if (before.revision !== String(revision) || checksum(before) !== guard) throw reject('Los datos cambiaron desde la revisión. Recarga y revisa el respaldo nuevamente.', 409);
    const nextRevision = await writeRestoreState(conn, {store:backup.store,cards:backup.cards,loyalty_events:backup.loyalty_events,business:backup.business,order_access:backup.order_access,order_surveys:backup.order_surveys});
    const after = await restoreState(conn);
    await conn.query('INSERT INTO restore_undo (id, snapshot, guard) VALUES (1, $1, $2) ON CONFLICT (id) DO UPDATE SET snapshot = $1, guard = $2', [before, checksum(after)]);
    return { ok:true, revision:nextRevision };
  });
}));
app.post('/api/restore/undo', ah(async (req, res) => {
  const { confirmation, revision } = req.body || {};
  if (confirmation !== 'DESHACER' || !/^(0|[1-9]\d{0,17})$/.test(String(revision ?? ''))) return res.status(400).json({ error: 'Confirmación no válida' });
  return transaction(res, async conn => {
    await lockRestore(conn);
    const current = await restoreState(conn);
    const undo = await conn.query('SELECT snapshot, guard FROM restore_undo WHERE id = 1 FOR UPDATE');
    if (!undo.rows.length) throw reject('No hay restauración para deshacer', 404);
    let currentGuard = checksum(current);
    if (undo.rows[0].snapshot.order_access === undefined && !current.order_access.length && !current.order_surveys.length) {
      const { order_access, order_surveys, ...legacy } = current;
      currentGuard = checksum(legacy);
    }
    if (current.revision !== String(revision) || currentGuard !== undo.rows[0].guard) throw reject('Los datos cambiaron desde la restauración; no se puede deshacer sin perder cambios.', 409);
    const nextRevision = await writeRestoreState(conn, undo.rows[0].snapshot);
    await conn.query('DELETE FROM restore_undo WHERE id = 1');
    return { ok:true, revision:nextRevision };
  });
}));

// Rutas públicas (las usa el cliente desde su tarjeta; el código de la tarjeta es secreto)
app.get('/manifest.webmanifest', (req, res) => {
  const c = okCode(req.query.c) ? req.query.c : '';
  res.type('application/manifest+json').json({
    name: 'ZorriGo', short_name: 'ZorriGo', lang: 'es',
    start_url: c ? '/tarjeta.html?c=' + c : '/', scope: '/',
    display: 'standalone', background_color: '#191919', theme_color: '#191919',
    icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any maskable' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any maskable' }]
  });
});
app.get('/p/vapid', (req, res) => res.json({ key: vapidPublic }));
app.get('/p/card/:code', ah(async (req, res) => {
  if (!okCode(req.params.code)) return res.status(404).json({ error: 'No existe' });
  const c = (await pool.query('SELECT name, stamps FROM cards WHERE code = $1', [req.params.code])).rows[0];
  if (!c) return res.status(404).json({ error: 'No existe' });
  res.json({ name: c.name, stamps: c.stamps, goal: GOAL, reward: REWARD });
}));
app.post('/p/subscribe', ah(async (req, res) => {
  const { code, sub } = req.body || {};
  if (!okCode(code) || !sub || !sub.endpoint) return res.status(400).json({ error: 'Datos no válidos' });
  const c = (await pool.query('SELECT 1 FROM cards WHERE code = $1', [code])).rows[0];
  if (!c) return res.status(404).json({ error: 'No existe' });
  await pool.query('INSERT INTO subs (endpoint, code, data) VALUES ($1, $2, $3) ON CONFLICT (endpoint) DO UPDATE SET code = $2, data = $3', [sub.endpoint, code, sub]);
  res.json({ ok: true });
}));

const validOrderToken = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
function findOrder(data, id) {
  const matches = Array.isArray(data?.orders) ? data.orders.filter(order => order && order.id === id) : [];
  return matches.length === 1 ? matches[0] : null;
}
async function publicOrder(token) {
  if (!validOrderToken(token)) return null;
  const result = await pool.query('SELECT a.order_id, s.data FROM order_access a CROSS JOIN store s WHERE a.token = $1 AND s.id = 1', [token]);
  if (!result.rows[0]) return null;
  return findOrder(result.rows[0].data, result.rows[0].order_id);
}
app.get('/orden.html', ah(async (req, res) => {
  res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  if (!await publicOrder(req.query.t)) return res.status(404).type('text').send('No disponible');
  res.sendFile(path.join(__dirname, 'orden.html'));
}));
app.get('/p/order/:token', ah(async (req, res) => {
  res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  const order = await publicOrder(req.params.token);
  if (!order) return res.status(404).json({ error: 'No disponible' });
  const result = await pool.query("SELECT v FROM settings WHERE k = 'business'");
  const business = businessData(result.rows[0]?.v);
  const survey = await pool.query('SELECT 1 FROM order_surveys WHERE order_id = $1', [order.id]);
  const history = Array.isArray(order.stageHistory) ? order.stageHistory : [];
  const lastStage = history.length ? history[history.length - 1]?.at : null;
  res.json({ business: { name: business.name, logo: business.logo, phone: business.phone }, bike: typeof order.bike === 'string' ? order.bike : '', model: typeof order.model === 'string' ? order.model : '', plates: typeof order.plates === 'string' ? order.plates : '', status: ['Recibida','En proceso','Lista','Entregada'].includes(order.status) ? order.status : '', date: typeof order.date === 'string' ? order.date : '', updated: typeof order.updatedAt === 'string' ? order.updatedAt : typeof lastStage === 'string' ? lastStage : '', surveyed: !!survey.rows.length });
}));
app.post('/p/order/:token/survey', ah(async (req, res) => {
  res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  const token = req.params.token, { rating, comment = '' } = req.body || {};
  if (!validOrderToken(token)) return res.status(404).json({ error: 'No disponible' });
  if (!Number.isInteger(rating) || rating < 1 || rating > 5 || typeof comment !== 'string' || comment.length > 500) return res.status(400).json({ error: 'Calificación o comentario no válidos' });
  return transaction(res, async conn => {
    const data = await storedData(conn);
    const access = await conn.query('SELECT order_id FROM order_access WHERE token = $1 FOR UPDATE', [token]);
    const order = access.rows[0] && findOrder(data, access.rows[0].order_id);
    if (!order) throw reject('No disponible', 404);
    if (order.status !== 'Entregada') throw reject('La encuesta está disponible al entregar la moto', 403);
    const result = await conn.query('INSERT INTO order_surveys (order_id, rating, comment) VALUES ($1, $2, $3) ON CONFLICT (order_id) DO NOTHING RETURNING order_id', [order.id, rating, comment.trim()]);
    if (!result.rows.length) throw reject('Esta encuesta ya fue respondida', 409);
    return { ok: true };
  });
}));
app.post('/api/orders/:id/access', ah(async (req, res) => transaction(res, async conn => {
  const data = await storedData(conn), order = findOrder(data, req.params.id);
  if (!order) throw reject('Orden no encontrada', 404);
  if (req.body?.regenerate !== undefined && typeof req.body.regenerate !== 'boolean') throw reject('Solicitud no válida');
  const token = crypto.randomBytes(32).toString('hex');
  if (req.body?.regenerate) await conn.query('INSERT INTO order_access (order_id, token) VALUES ($1, $2) ON CONFLICT (order_id) DO UPDATE SET token = EXCLUDED.token', [order.id, token]);
  else await conn.query('INSERT INTO order_access (order_id, token) VALUES ($1, $2) ON CONFLICT (order_id) DO NOTHING', [order.id, token]);
  const access = await conn.query('SELECT token FROM order_access WHERE order_id = $1', [order.id]);
  res.set('Cache-Control', 'no-store');
  return { token: access.rows[0].token };
})));
app.get('/api/order-surveys', ah(async (req, res) => {
  const result = await pool.query('SELECT order_id, rating, comment, created FROM order_surveys ORDER BY created DESC');
  res.set('Cache-Control', 'no-store');
  res.json(result.rows);
}));

// Rutas del taller (protegidas con la contraseña)
app.get('/api/cards', ah(async (req, res) => {
  const r = await pool.query('SELECT c.code, c.name, c.phone, c.client_id, c.stamps, (SELECT count(*) FROM subs s WHERE s.code = c.code)::int AS subs FROM cards c ORDER BY c.name');
  res.json({ goal: GOAL, cards: r.rows });
}));
app.post('/api/cards', ah(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 80);
  if (!name) return res.status(400).json({ error: 'Falta el nombre' });
  const code = crypto.randomBytes(5).toString('hex');
  await pool.query('INSERT INTO cards (code, name, phone) VALUES ($1, $2, $3)', [code, name, String(req.body.phone || '').slice(0, 30)]);
  res.json({ code });
}));
const reject = (message, status = 400) => Object.assign(new Error(message), { status });
async function transaction(res, fn) {
  const conn = await pool.connect();
  try {
    await conn.query('BEGIN');
    const result = await fn(conn);
    await conn.query('COMMIT');
    res.json(result);
  } catch (e) {
    await conn.query('ROLLBACK');
    if (e.status) return res.status(e.status).json({ error: e.message });
    if (e.code === '23505') return res.status(409).json({ error: 'Cliente u orden ya registrados' });
    throw e;
  } finally { conn.release(); }
}
async function storedData(conn) {
  const result = await conn.query('SELECT data FROM store WHERE id = 1 FOR UPDATE');
  if (!result.rows[0]) throw reject('No hay datos del taller');
  return result.rows[0].data;
}
app.post('/api/cards/:code/link', ah(async (req, res) => transaction(res, async conn => {
  const id = req.body.clientId;
  if (typeof id !== 'string' || !id) throw reject('Selecciona un cliente');
  const data = await storedData(conn);
  if (!Array.isArray(data.clients) || data.clients.filter(c => c && c.id === id).length !== 1) throw reject('Cliente no encontrado o ambiguo');
  const result = await conn.query('SELECT client_id FROM cards WHERE code = $1 FOR UPDATE', [req.params.code]);
  if (!result.rows[0]) throw reject('Tarjeta no encontrada', 404);
  if (result.rows[0].client_id && result.rows[0].client_id !== id) throw reject('La tarjeta ya está vinculada', 409);
  await conn.query('UPDATE cards SET client_id = $2 WHERE code = $1', [req.params.code, id]);
  return { ok: true };
})));
app.post('/api/cards/:code/stamp', ah(async (req, res) => transaction(res, async conn => {
  const id = req.body.orderId;
  if (typeof id !== 'string' || !id) throw reject('Selecciona una orden');
  const data = await storedData(conn);
  const orders = Array.isArray(data.orders) ? data.orders.filter(o => o && o.id === id) : [];
  if (orders.length !== 1) throw reject('Orden no encontrada o ambigua');
  const order = orders[0];
  const cards = await conn.query('SELECT client_id, stamps FROM cards WHERE code = $1 FOR UPDATE', [req.params.code]);
  const card = cards.rows[0];
  if (!card) throw reject('Tarjeta no encontrada', 404);
  if (!card.client_id || card.client_id !== order.clientId || !Array.isArray(data.clients) || data.clients.filter(c => c && c.id === card.client_id).length !== 1) throw reject('La orden no corresponde a un cliente vinculado');
  const validNumber = n => typeof n === 'number' && Number.isFinite(n) && n >= 0;
  if (!validNumber(order.labor) || !validNumber(order.paid) || !Array.isArray(order.items) || order.items.some(i => !i || !validNumber(i.qty) || !validNumber(i.price))) throw reject('Importes de la orden no válidos');
  const total = order.items.reduce((sum, item) => sum + item.qty * item.price, order.labor);
  if (!Number.isFinite(total) || total < 250 || order.paid < total) throw reject('La orden debe estar pagada y ser de al menos $250');
  await conn.query("INSERT INTO loyalty_events (card_code, client_id, order_id, kind) VALUES ($1, $2, $3, 'stamp')", [req.params.code, card.client_id, id]);
  const updated = await conn.query('UPDATE cards SET stamps = stamps + 1 WHERE code = $1 RETURNING stamps', [req.params.code]);
  return { stamps: updated.rows[0].stamps };
})));
app.post('/api/cards/:code/redeem', ah(async (req, res) => transaction(res, async conn => {
  const result = await conn.query('UPDATE cards SET stamps = stamps - $2 WHERE code = $1 AND client_id IS NOT NULL AND stamps >= $2 RETURNING client_id, stamps', [req.params.code, GOAL]);
  if (!result.rows[0]) throw reject('Tarjeta no vinculada o sellos insuficientes');
  await conn.query("INSERT INTO loyalty_events (card_code, client_id, kind) VALUES ($1, $2, 'redeem')", [req.params.code, result.rows[0].client_id]);
  return { ok: true, stamps: result.rows[0].stamps };
})));
app.delete('/api/cards/:code', ah(async (req, res) => transaction(res, async conn => {
  const card = await conn.query('SELECT code FROM cards WHERE code = $1 FOR UPDATE', [req.params.code]);
  if (!card.rows[0]) throw reject('Tarjeta no encontrada', 404);
  const events = await conn.query('SELECT 1 FROM loyalty_events WHERE card_code = $1 LIMIT 1', [req.params.code]);
  if (events.rows.length) throw reject('No se puede eliminar una tarjeta con historial', 409);
  await conn.query('DELETE FROM subs WHERE code = $1', [req.params.code]);
  await conn.query('DELETE FROM cards WHERE code = $1', [req.params.code]);
  return { ok: true };
})));
app.post('/api/promo', (req, res) => res.status(410).json({ error: 'Envío masivo deshabilitado; usa promociones con consentimiento' }));

app.use(express.static(path.join(__dirname, 'public')));

(async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS store (
    id int PRIMARY KEY, data jsonb NOT NULL, updated timestamptz DEFAULT now())`);
  await pool.query('ALTER TABLE store ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 0');
  await initLoyalty();
  await pool.query('CREATE TABLE IF NOT EXISTS restore_undo (id int PRIMARY KEY CHECK (id = 1), snapshot jsonb NOT NULL, guard text NOT NULL)');
  await pool.query("CREATE TABLE IF NOT EXISTS order_access (order_id text PRIMARY KEY, token text UNIQUE NOT NULL CHECK (token ~ '^[a-f0-9]{64}$'))");
  await pool.query('CREATE TABLE IF NOT EXISTS order_surveys (order_id text PRIMARY KEY, rating int NOT NULL CHECK (rating BETWEEN 1 AND 5), comment text NOT NULL CHECK (char_length(comment) <= 500), created timestamptz NOT NULL DEFAULT now())');
  app.listen(process.env.PORT || 3000, () => console.log('ZorriGo listo'));
})().catch(e => { console.error(e); process.exit(1); });
