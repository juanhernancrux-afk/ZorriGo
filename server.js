const express = require('express');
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

app.use(express.static(path.join(__dirname, 'public')));

(async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS store (
    id int PRIMARY KEY, data jsonb NOT NULL, updated timestamptz DEFAULT now())`);
  app.listen(process.env.PORT || 3000, () => console.log('ZorriGo listo'));
})().catch(e => { console.error(e); process.exit(1); });
