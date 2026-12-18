/**
 * Products CRUD – hardened Express web API + static client.
 * See README.md for the OWASP Top 10 (2021) mapping.
 *
 * Public  : GET  /api/products, /api/products/:id, /api/categories, /api/auth/me
 * Auth    : POST /api/auth/login, /api/auth/logout, /api/auth/password
 * Protected (session cookie + CSRF header): POST/PUT/DELETE on products and categories
 */
'use strict';

const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');

/* ------------------------------------------------------------------ */
/* Configuration (A02, A05)                                            */
/* ------------------------------------------------------------------ */
const IS_PROD = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.PORT) || 3000;
const BCRYPT_COST = 12;
const SESSION_TTL_S = 2 * 60 * 60; // 2 hours
const TOKEN_ID = 'products-app';
const COOKIE_NAME = IS_PROD ? '__Host-session' : 'session'; // __Host- needs Secure + Path=/

let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  if (IS_PROD) {
    console.error('FATAL: set JWT_SECRET (at least 32 random characters) when NODE_ENV=production.');
    process.exit(1);
  }
  JWT_SECRET = crypto.randomBytes(48).toString('hex');
  console.warn('[security] JWT_SECRET missing or shorter than 32 chars: using a random secret for this run (sessions end on restart).');
}

const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'db.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const LOG_DIR = path.join(__dirname, 'logs');
const AUDIT_FILE = path.join(LOG_DIR, 'audit.log');
const PUBLIC_DIR = path.join(__dirname, 'public');
for (const d of [DATA_DIR, UPLOAD_DIR, LOG_DIR]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });

/* ------------------------------------------------------------------ */
/* Security audit log (A09)                                            */
/* ------------------------------------------------------------------ */
function audit(event, req, extra) {
  const entry = {
    time: new Date().toISOString(),
    event,
    ip: req && req.ip,
    user: req && req.user ? req.user.username : undefined,
    ...(extra || {})
  };
  const line = JSON.stringify(entry); // JSON encoding neutralises log-injection (newlines etc.)
  console.log('[audit] ' + line);
  fs.appendFile(AUDIT_FILE, line + '\n', { mode: 0o600 }, () => {});
}

/* ------------------------------------------------------------------ */
/* JSON file "database"                                                */
/* ------------------------------------------------------------------ */
function saveDb(db) {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE); // atomic replace
}

function loadDb() {
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
}

function initialAdminPassword() {
  const fromEnv = process.env.ADMIN_PASSWORD;
  if (fromEnv && fromEnv.length >= 12 && fromEnv.length <= 72) return { password: fromEnv, generated: false };
  return { password: crypto.randomBytes(12).toString('base64url'), generated: true };
}

function announcePassword(password) {
  console.log('\n================================================================');
  console.log(' Admin account ready.   username: admin');
  console.log(' Password: ' + password);
  console.log(' Save it now (it is not shown again) and change it after sign-in.');
  console.log('================================================================\n');
}

function seed(passwordHash) {
  const now = new Date().toISOString();
  return {
    users: [{ id: 1, username: 'admin', passwordHash, tokensValidAfter: 0 }],
    categories: [
      { id: 1, name: 'Electronics' },
      { id: 2, name: 'Books' },
      { id: 3, name: 'Home & Kitchen' }
    ],
    products: [
      { id: 1, name: 'Wireless Headphones', description: 'Over-ear, 30-hour battery.', price: 89.9, stock: 24, categoryId: 1, image: null, createdAt: now, updatedAt: now },
      { id: 2, name: 'Mechanical Keyboard', description: 'Hot-swappable switches, USB-C.', price: 119, stock: 12, categoryId: 1, image: null, createdAt: now, updatedAt: now },
      { id: 3, name: 'The Pragmatic Programmer', description: 'Classic software craftsmanship.', price: 39.5, stock: 40, categoryId: 2, image: null, createdAt: now, updatedAt: now },
      { id: 4, name: 'Cast Iron Skillet', description: '26 cm, pre-seasoned.', price: 34, stock: 18, categoryId: 3, image: null, createdAt: now, updatedAt: now }
    ]
  };
}

// A07: no default credentials. First run creates a random (or ADMIN_PASSWORD) admin password,
// and any account still using the old demo password "admin123" is reset.
function ensureDb() {
  if (!fs.existsSync(DATA_FILE)) {
    const { password, generated } = initialAdminPassword();
    saveDb(seed(bcrypt.hashSync(password, BCRYPT_COST)));
    if (generated) announcePassword(password);
    audit('admin_created', null, { generatedPassword: generated });
    return;
  }
  const db = loadDb();
  let changed = false;
  for (const u of db.users) {
    if (bcrypt.compareSync('admin123', u.passwordHash)) {
      const { password } = { password: crypto.randomBytes(12).toString('base64url') };
      u.passwordHash = bcrypt.hashSync(password, BCRYPT_COST);
      u.tokensValidAfter = Date.now();
      announcePassword(password);
      audit('default_password_reset', null, { username: u.username });
      changed = true;
    }
  }
  if (changed) saveDb(db);
}
ensureDb();

const nextId = (list) => list.reduce((m, x) => Math.max(m, x.id), 0) + 1;
const parseId = (v) => ((typeof v === 'string' || typeof v === 'number') && /^\d{1,9}$/.test(String(v)) ? Number(v) : null);
const DUMMY_HASH = bcrypt.hashSync('timing-equaliser-not-a-real-password', BCRYPT_COST);
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* ------------------------------------------------------------------ */
/* Image uploads (A04, A05, A08)                                       */
/* ------------------------------------------------------------------ */
const EXT = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif', 'image/webp': '.webp' };

const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    // Server-generated name: the client's file name never touches the file system
    filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex') + EXT[file.mimetype])
  }),
  fileFilter: (req, file, cb) => {
    if (EXT[file.mimetype]) return cb(null, true);
    cb(new Error('Image must be a JPEG, PNG, GIF or WebP file.'));
  },
  limits: { fileSize: 2 * 1024 * 1024, files: 1, fields: 10, fieldSize: 4096, parts: 12, headerPairs: 50 }
}).single('image');

// The declared MIME type is client-controlled, so also check the file's magic bytes.
function looksLikeImage(file) {
  let fd;
  try {
    fd = fs.openSync(file.path, 'r');
    const head = Buffer.alloc(12);
    fs.readSync(fd, head, 0, 12, 0);
    switch (file.mimetype) {
      case 'image/jpeg': return head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff;
      case 'image/png': return head.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
      case 'image/gif': return ['GIF87a', 'GIF89a'].includes(head.toString('latin1', 0, 6));
      case 'image/webp': return head.toString('latin1', 0, 4) === 'RIFF' && head.toString('latin1', 8, 12) === 'WEBP';
      default: return false;
    }
  } catch (e) {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function removeImageFile(imagePath) {
  if (typeof imagePath !== 'string' || !imagePath.startsWith('/uploads/')) return;
  fs.unlink(path.join(UPLOAD_DIR, path.basename(imagePath)), () => {}); // basename blocks path traversal
}

const discardUpload = (req) => {
  if (req.file) removeImageFile('/uploads/' + req.file.filename);
};

function handleUpload(req, res, next) {
  upload(req, res, (err) => {
    if (err) {
      const msg = err.code === 'LIMIT_FILE_SIZE' ? 'Image must be 2 MB or smaller.' : 'Upload rejected: ' + (err.code ? 'invalid form data.' : err.message);
      audit('upload_rejected', req, { reason: err.code || err.message });
      return res.status(400).json({ error: msg });
    }
    if (req.file && !looksLikeImage(req.file)) {
      discardUpload(req);
      audit('upload_rejected', req, { reason: 'content does not match image type' });
      return res.status(400).json({ error: 'That file is not a valid image.' });
    }
    next();
  });
}

/* ------------------------------------------------------------------ */
/* Sessions: HttpOnly cookie + CSRF token (A01, A07, A08)              */
/* ------------------------------------------------------------------ */
const cookieBase = { httpOnly: true, secure: IS_PROD, sameSite: 'strict', path: '/' };
const revokedJti = new Map(); // jti -> expiry (ms)
setInterval(() => {
  const now = Date.now();
  for (const [k, exp] of revokedJti) if (exp < now) revokedJti.delete(k);
}, 10 * 60 * 1000).unref();

function issueSession(res, user) {
  const csrf = crypto.randomBytes(24).toString('base64url');
  const token = jwt.sign({ username: user.username, csrf }, JWT_SECRET, {
    algorithm: 'HS256', // pinned: no "alg: none" / algorithm confusion
    expiresIn: SESSION_TTL_S,
    subject: String(user.id),
    jwtid: crypto.randomUUID(),
    issuer: TOKEN_ID,
    audience: TOKEN_ID
  });
  res.cookie(COOKIE_NAME, token, { ...cookieBase, maxAge: SESSION_TTL_S * 1000 });
  return csrf;
}

const clearSession = (res) => res.clearCookie(COOKIE_NAME, cookieBase);

function readSession(req) {
  const token = req.cookies && req.cookies[COOKIE_NAME];
  if (typeof token !== 'string' || !token) return { reason: 'missing' };
  let payload;
  try {
    payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'], issuer: TOKEN_ID, audience: TOKEN_ID });
  } catch (e) {
    return { reason: 'invalid' };
  }
  if (revokedJti.has(payload.jti)) return { reason: 'revoked' };
  const user = loadDb().users.find((u) => String(u.id) === payload.sub);
  if (!user || payload.iat * 1000 < (user.tokensValidAfter || 0)) return { reason: 'stale' };
  return { payload, user };
}

function requireAuth(req, res, next) {
  const s = readSession(req);
  if (!s.payload) {
    audit('auth_failed', req, { reason: s.reason, method: req.method, path: req.originalUrl.slice(0, 200) });
    if (s.reason !== 'missing') clearSession(res);
    return res.status(401).json({ error: 'Sign in to continue.' });
  }
  req.user = { id: s.user.id, username: s.user.username };
  req.session = s.payload;
  next();
}

function requireCsrf(req, res, next) {
  const sent = Buffer.from(typeof req.get('x-csrf-token') === 'string' ? req.get('x-csrf-token') : '');
  const expected = Buffer.from(req.session.csrf);
  if (sent.length !== expected.length || !crypto.timingSafeEqual(sent, expected)) {
    audit('csrf_failed', req, { method: req.method, path: req.originalUrl.slice(0, 200) });
    return res.status(403).json({ error: 'Request blocked: missing or invalid security token. Reload the page and try again.' });
  }
  next();
}

// Defence in depth on top of SameSite=Strict and the CSRF token: browsers always send Origin on cross-site writes.
function sameOriginOnly(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const origin = req.get('origin');
  if (origin) {
    let host = null;
    try { host = new URL(origin).host; } catch (e) { /* "null" or malformed */ }
    if (host !== req.get('host')) {
      audit('origin_rejected', req, { origin: String(origin).slice(0, 200) });
      return res.status(403).json({ error: 'Cross-origin request blocked.' });
    }
  }
  next();
}

/* ------------------------------------------------------------------ */
/* Rate limiting (A04, A07)                                            */
/* ------------------------------------------------------------------ */
const limited = (name) => (req, res) => {
  audit('rate_limited', req, { limiter: name, path: req.originalUrl.slice(0, 200) });
  res.status(429).json({ error: 'Too many requests. Please wait a few minutes and try again.' });
};
const common = { windowMs: 15 * 60 * 1000, standardHeaders: 'draft-7', legacyHeaders: false };
const apiLimiter = rateLimit({ ...common, limit: 600, handler: limited('api') });
const writeLimiter = rateLimit({ ...common, limit: 120, handler: limited('write') });
const loginLimiter = rateLimit({ ...common, limit: 10, skipSuccessfulRequests: true, handler: limited('login') });

const protect = [requireAuth, requireCsrf, writeLimiter];

/* ------------------------------------------------------------------ */
/* App + security headers (A05)                                        */
/* ------------------------------------------------------------------ */
const app = express();
const hops = Number(process.env.TRUST_PROXY); // set to 1 behind one reverse proxy so req.ip is the real client
if (Number.isInteger(hops) && hops > 0) app.set('trust proxy', hops);

app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        upgradeInsecureRequests: IS_PROD ? [] : null
      }
    }
  })
); // also sets HSTS, nosniff, Referrer-Policy, X-Frame-Options, hides X-Powered-By
app.use(cookieParser());

// A06/A08: front-end libraries come from node_modules (pinned by package-lock), not third-party CDNs.
const vendor = {
  '/vendor/axios.min.js': ['axios', 'dist', 'axios.min.js'],
  '/vendor/bootstrap.min.css': ['bootstrap', 'dist', 'css', 'bootstrap.min.css'],
  '/vendor/bootstrap.bundle.min.js': ['bootstrap', 'dist', 'js', 'bootstrap.bundle.min.js']
};
for (const [url, parts] of Object.entries(vendor)) {
  app.get(url, (req, res) => res.sendFile(path.join(__dirname, 'node_modules', ...parts)));
}

app.use(express.static(PUBLIC_DIR, { dotfiles: 'ignore' }));
app.use(
  '/uploads',
  (req, res, next) => {
    res.set('Content-Security-Policy', "default-src 'none'; sandbox");
    res.set('Cross-Origin-Resource-Policy', 'same-origin');
    next();
  },
  express.static(UPLOAD_DIR, { index: false, dotfiles: 'deny' })
);

/* ------------------------------------------------------------------ */
/* API                                                                 */
/* ------------------------------------------------------------------ */
const api = express.Router();
app.use('/api', api);
api.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});
api.use(sameOriginOnly);
api.use(apiLimiter);
api.use(express.json({ limit: '10kb', strict: true }));

/* ---- Auth ---- */
api.post(
  '/auth/login',
  loginLimiter,
  ah(async (req, res) => {
    const b = req.body || {};
    const username = typeof b.username === 'string' ? b.username.trim().slice(0, 64) : '';
    const password = typeof b.password === 'string' && b.password.length <= 1024 ? b.password : '';

    const user = loadDb().users.find((u) => u.username === username);
    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH); // same work either way
    if (!user || !ok || !password) {
      audit('login_failed', req, { username });
      return res.status(401).json({ error: 'Wrong username or password.' }); // generic: no user enumeration
    }
    const csrfToken = issueSession(res, user);
    req.user = user;
    audit('login_success', req);
    res.json({ user: { id: user.id, username: user.username }, csrfToken });
  })
);

api.get('/auth/me', (req, res) => {
  const s = readSession(req);
  if (!s.payload) return res.json({ user: null });
  res.json({ user: { id: s.user.id, username: s.user.username }, csrfToken: s.payload.csrf });
});

api.post('/auth/logout', (req, res) => {
  const s = readSession(req);
  if (s.payload) {
    revokedJti.set(s.payload.jti, s.payload.exp * 1000);
    req.user = s.user;
    audit('logout', req);
  }
  clearSession(res);
  res.status(204).end();
});

api.post(
  '/auth/password',
  requireAuth,
  requireCsrf,
  loginLimiter,
  ah(async (req, res) => {
    const b = req.body || {};
    const current = typeof b.currentPassword === 'string' ? b.currentPassword : '';
    const next = typeof b.newPassword === 'string' ? b.newPassword : '';
    if (next.length < 12 || next.length > 72) {
      return res.status(400).json({ error: 'New password must be 12 to 72 characters.' });
    }
    if (next === current || next.toLowerCase() === req.user.username.toLowerCase()) {
      return res.status(400).json({ error: 'Choose a password that is different from your current one and your username.' });
    }
    const existing = loadDb().users.find((u) => u.id === req.user.id);
    if (!existing || !(await bcrypt.compare(current, existing.passwordHash))) {
      audit('password_change_failed', req);
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }
    const hash = await bcrypt.hash(next, BCRYPT_COST);

    const db = loadDb(); // re-read after the async work to avoid overwriting concurrent changes
    const user = db.users.find((u) => u.id === req.user.id);
    user.passwordHash = hash;
    user.tokensValidAfter = Math.floor(Date.now() / 1000) * 1000; // invalidates every older session
    saveDb(db);
    audit('password_changed', req);
    res.json({ csrfToken: issueSession(res, user) });
  })
);

/* ---- Categories ---- */
api.get('/categories', (req, res) => {
  const db = loadDb();
  res.json(
    db.categories
      .map((c) => ({ ...c, productCount: db.products.filter((p) => p.categoryId === c.id).length }))
      .sort((a, b) => a.name.localeCompare(b.name))
  );
});

function validCategoryName(db, raw, ignoreId) {
  const n = typeof raw === 'string' ? raw.trim() : '';
  if (!n) return { error: 'Category name is required.' };
  if (n.length > 60) return { error: 'Category name must be 60 characters or fewer.' };
  if (db.categories.some((c) => c.id !== ignoreId && c.name.toLowerCase() === n.toLowerCase())) {
    return { error: 'A category with this name already exists.' };
  }
  return { value: n };
}

api.post('/categories', protect, (req, res) => {
  const db = loadDb();
  const v = validCategoryName(db, req.body && req.body.name);
  if (v.error) return res.status(400).json({ error: v.error });
  const category = { id: nextId(db.categories), name: v.value };
  db.categories.push(category);
  saveDb(db);
  audit('category_created', req, { id: category.id });
  res.status(201).json(category);
});

api.put('/categories/:id', protect, (req, res) => {
  const db = loadDb();
  const id = parseId(req.params.id);
  const category = id && db.categories.find((c) => c.id === id);
  if (!category) return res.status(404).json({ error: 'Category not found.' });
  const v = validCategoryName(db, req.body && req.body.name, id);
  if (v.error) return res.status(400).json({ error: v.error });
  category.name = v.value;
  saveDb(db);
  audit('category_updated', req, { id });
  res.json(category);
});

api.delete('/categories/:id', protect, (req, res) => {
  const db = loadDb();
  const id = parseId(req.params.id);
  const idx = id ? db.categories.findIndex((c) => c.id === id) : -1;
  if (idx === -1) return res.status(404).json({ error: 'Category not found.' });
  if (db.products.some((p) => p.categoryId === id)) {
    return res.status(409).json({ error: 'Move or delete this category\u2019s products first.' });
  }
  db.categories.splice(idx, 1);
  saveDb(db);
  audit('category_deleted', req, { id });
  res.status(204).end();
});

/* ---- Products ---- */
const withCategory = (db, p) => {
  const c = db.categories.find((x) => x.id === p.categoryId);
  return { ...p, categoryName: c ? c.name : null };
};

function toPrice(v) {
  const s = typeof v === 'number' ? String(v) : typeof v === 'string' ? v.trim() : '';
  return /^\d{1,7}(\.\d{1,2})?$/.test(s) ? Number(s) : NaN;
}
function toStock(v) {
  if (v === undefined || v === '') return 0;
  const s = typeof v === 'number' ? String(v) : typeof v === 'string' ? v.trim() : '';
  return /^\d{1,9}$/.test(s) ? Number(s) : NaN;
}

// Whitelist of fields: anything else in the request body is ignored (no mass assignment).
function parseProduct(db, body) {
  const b = body || {};
  const name = typeof b.name === 'string' ? b.name.trim() : '';
  const description = typeof b.description === 'string' ? b.description.trim() : '';
  const price = toPrice(b.price);
  const stock = toStock(b.stock);
  const categoryId = parseId(b.categoryId);

  if (!name) return { error: 'Name is required.' };
  if (name.length > 100) return { error: 'Name must be 100 characters or fewer.' };
  if (description.length > 1000) return { error: 'Description must be 1000 characters or fewer.' };
  if (!Number.isFinite(price)) return { error: 'Price must be a number such as 19.99.' };
  if (!Number.isFinite(stock)) return { error: 'Stock must be a whole number, 0 or more.' };
  if (!categoryId || !db.categories.some((c) => c.id === categoryId)) return { error: 'Choose a valid category.' };
  return { value: { name, description, price, stock, categoryId } };
}

api.get('/products', (req, res) => {
  const db = loadDb();
  const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 100).toLowerCase() : '';
  const categoryId = parseId(req.query.categoryId);

  let list = db.products;
  if (categoryId) list = list.filter((p) => p.categoryId === categoryId);
  if (q) list = list.filter((p) => (p.name + ' ' + p.description).toLowerCase().includes(q));
  res.json(list.slice().sort((a, b) => b.id - a.id).slice(0, 200).map((p) => withCategory(db, p)));
});

api.get('/products/:id', (req, res) => {
  const db = loadDb();
  const id = parseId(req.params.id);
  const p = id && db.products.find((x) => x.id === id);
  if (!p) return res.status(404).json({ error: 'Product not found.' });
  res.json(withCategory(db, p));
});

api.post('/products', protect, handleUpload, (req, res) => {
  const db = loadDb();
  const v = parseProduct(db, req.body);
  if (v.error) {
    discardUpload(req);
    return res.status(400).json({ error: v.error });
  }
  const now = new Date().toISOString();
  const product = {
    id: nextId(db.products),
    ...v.value,
    image: req.file ? '/uploads/' + req.file.filename : null,
    createdAt: now,
    updatedAt: now
  };
  db.products.push(product);
  saveDb(db);
  audit('product_created', req, { id: product.id });
  res.status(201).json(withCategory(db, product));
});

api.put('/products/:id', protect, handleUpload, (req, res) => {
  const db = loadDb();
  const id = parseId(req.params.id);
  const product = id && db.products.find((x) => x.id === id);
  if (!product) {
    discardUpload(req);
    return res.status(404).json({ error: 'Product not found.' });
  }
  const v = parseProduct(db, req.body);
  if (v.error) {
    discardUpload(req);
    return res.status(400).json({ error: v.error });
  }
  Object.assign(product, v.value);
  if (req.file) {
    removeImageFile(product.image);
    product.image = '/uploads/' + req.file.filename;
  } else if (req.body && req.body.removeImage === 'true') {
    removeImageFile(product.image);
    product.image = null;
  }
  product.updatedAt = new Date().toISOString();
  saveDb(db);
  audit('product_updated', req, { id });
  res.json(withCategory(db, product));
});

api.delete('/products/:id', protect, (req, res) => {
  const db = loadDb();
  const id = parseId(req.params.id);
  const idx = id ? db.products.findIndex((x) => x.id === id) : -1;
  if (idx === -1) return res.status(404).json({ error: 'Product not found.' });
  const [removed] = db.products.splice(idx, 1);
  removeImageFile(removed.image);
  saveDb(db);
  audit('product_deleted', req, { id });
  res.status(204).end();
});

/* ---- Fallbacks: no stack traces or internals leak to clients (A05) ---- */
api.use((req, res) => res.status(404).json({ error: 'Unknown API endpoint.' }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON.' });
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Request body too large.' });
  console.error('[error]', err && err.stack ? err.stack : err);
  res.status(500).json({ error: 'Something went wrong on the server.' });
});

app.listen(PORT, () => {
  console.log(`Products app running at http://localhost:${PORT} (${IS_PROD ? 'production' : 'development'} mode)`);
  if (IS_PROD) console.log('Serve it over HTTPS (reverse proxy): session cookies are Secure-only in production.');
});
