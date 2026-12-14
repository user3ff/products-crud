/**
 * Products CRUD – Express web API + static client
 *
 * Public  : GET  /api/products, /api/products/:id, /api/categories
 * Auth    : POST /api/auth/login, GET /api/auth/me
 * Protected (Bearer JWT): POST/PUT/DELETE on /api/products and /api/categories
 */
const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-secret-change-me';
const TOKEN_TTL = '2h';

const DATA_FILE = path.join(__dirname, 'data', 'db.json');
const UPLOAD_DIR = path.join(__dirname, 'public', 'uploads');
fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* ------------------------------------------------------------------ */
/* JSON file "database"                                                */
/* ------------------------------------------------------------------ */
function seed() {
  const now = new Date().toISOString();
  return {
    users: [
      {
        id: 1,
        username: 'admin',
        passwordHash: bcrypt.hashSync('admin123', 10) // change after first run
      }
    ],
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

function loadDb() {
  if (!fs.existsSync(DATA_FILE)) saveDb(seed());
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
}

function saveDb(db) {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DATA_FILE); // atomic replace
}

const nextId = (list) => list.reduce((m, x) => Math.max(m, x.id), 0) + 1;

/* ------------------------------------------------------------------ */
/* Image uploads                                                       */
/* ------------------------------------------------------------------ */
const EXT = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif', 'image/webp': '.webp' };

const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex') + EXT[file.mimetype])
  }),
  fileFilter: (req, file, cb) => {
    if (EXT[file.mimetype]) return cb(null, true);
    cb(new Error('Image must be a JPEG, PNG, GIF or WebP file.'));
  },
  limits: { fileSize: 2 * 1024 * 1024 } // 2 MB
}).single('image');

// Wrap multer so its errors become clean 400 JSON responses
const handleUpload = (req, res, next) =>
  upload(req, res, (err) => {
    if (!err) return next();
    const msg = err.code === 'LIMIT_FILE_SIZE' ? 'Image must be 2 MB or smaller.' : err.message;
    res.status(400).json({ error: msg });
  });

function removeImageFile(imagePath) {
  if (!imagePath || !imagePath.startsWith('/uploads/')) return;
  const file = path.join(UPLOAD_DIR, path.basename(imagePath));
  fs.unlink(file, () => {}); // ignore errors (file may already be gone)
}

/* ------------------------------------------------------------------ */
/* Auth                                                                */
/* ------------------------------------------------------------------ */
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
  }
}

/* ------------------------------------------------------------------ */
/* App                                                                 */
/* ------------------------------------------------------------------ */
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
// Serve axios from node_modules so the client works without a CDN
app.use('/vendor/axios', express.static(path.join(__dirname, 'node_modules', 'axios', 'dist')));

const api = express.Router();
app.use('/api', api);

/* ---- Auth routes ---- */
api.post('/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const db = loadDb();
  const user = db.users.find((u) => u.username === String(username || '').trim());
  // Compare against a hash either way to keep timing similar
  const hash = user ? user.passwordHash : '$2a$10$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvali';
  const ok = bcrypt.compareSync(String(password || ''), hash);
  if (!user || !ok) return res.status(401).json({ error: 'Wrong username or password.' });

  const token = jwt.sign({ sub: user.id, username: user.username }, JWT_SECRET, { expiresIn: TOKEN_TTL });
  res.json({ token, user: { id: user.id, username: user.username } });
});

api.get('/auth/me', requireAuth, (req, res) => {
  res.json({ user: { id: req.user.sub, username: req.user.username } });
});

/* ---- Categories ---- */
api.get('/categories', (req, res) => {
  const db = loadDb();
  const out = db.categories
    .map((c) => ({ ...c, productCount: db.products.filter((p) => p.categoryId === c.id).length }))
    .sort((a, b) => a.name.localeCompare(b.name));
  res.json(out);
});

function validCategoryName(db, name, ignoreId) {
  const n = String(name || '').trim();
  if (!n) return { error: 'Category name is required.' };
  if (n.length > 60) return { error: 'Category name must be 60 characters or fewer.' };
  if (db.categories.some((c) => c.id !== ignoreId && c.name.toLowerCase() === n.toLowerCase())) {
    return { error: 'A category with this name already exists.' };
  }
  return { value: n };
}

api.post('/categories', requireAuth, (req, res) => {
  const db = loadDb();
  const v = validCategoryName(db, req.body && req.body.name);
  if (v.error) return res.status(400).json({ error: v.error });
  const category = { id: nextId(db.categories), name: v.value };
  db.categories.push(category);
  saveDb(db);
  res.status(201).json(category);
});

api.put('/categories/:id', requireAuth, (req, res) => {
  const db = loadDb();
  const id = Number(req.params.id);
  const category = db.categories.find((c) => c.id === id);
  if (!category) return res.status(404).json({ error: 'Category not found.' });
  const v = validCategoryName(db, req.body && req.body.name, id);
  if (v.error) return res.status(400).json({ error: v.error });
  category.name = v.value;
  saveDb(db);
  res.json(category);
});

api.delete('/categories/:id', requireAuth, (req, res) => {
  const db = loadDb();
  const id = Number(req.params.id);
  const idx = db.categories.findIndex((c) => c.id === id);
  if (idx === -1) return res.status(404).json({ error: 'Category not found.' });
  if (db.products.some((p) => p.categoryId === id)) {
    return res.status(409).json({ error: 'Move or delete this category\u2019s products first.' });
  }
  db.categories.splice(idx, 1);
  saveDb(db);
  res.status(204).end();
});

/* ---- Products ---- */
const withCategory = (db, p) => {
  const c = db.categories.find((x) => x.id === p.categoryId);
  return { ...p, categoryName: c ? c.name : null };
};

function parseProduct(db, body) {
  const name = String(body.name || '').trim();
  const description = String(body.description || '').trim();
  const price = Number(body.price);
  const stock = body.stock === undefined || body.stock === '' ? 0 : Number(body.stock);
  const categoryId = Number(body.categoryId);

  if (!name) return { error: 'Name is required.' };
  if (name.length > 100) return { error: 'Name must be 100 characters or fewer.' };
  if (description.length > 1000) return { error: 'Description must be 1000 characters or fewer.' };
  if (!Number.isFinite(price) || price < 0) return { error: 'Price must be a number, 0 or more.' };
  if (!Number.isInteger(stock) || stock < 0) return { error: 'Stock must be a whole number, 0 or more.' };
  if (!db.categories.some((c) => c.id === categoryId)) return { error: 'Choose a valid category.' };

  return { value: { name, description, price: Math.round(price * 100) / 100, stock, categoryId } };
}

api.get('/products', (req, res) => {
  const db = loadDb();
  const q = String(req.query.q || '').trim().toLowerCase();
  const categoryId = req.query.categoryId ? Number(req.query.categoryId) : null;

  let list = db.products;
  if (categoryId) list = list.filter((p) => p.categoryId === categoryId);
  if (q) list = list.filter((p) => (p.name + ' ' + p.description).toLowerCase().includes(q));

  list = list.slice().sort((a, b) => b.id - a.id).map((p) => withCategory(db, p));
  res.json(list);
});

api.get('/products/:id', (req, res) => {
  const db = loadDb();
  const p = db.products.find((x) => x.id === Number(req.params.id));
  if (!p) return res.status(404).json({ error: 'Product not found.' });
  res.json(withCategory(db, p));
});

api.post('/products', requireAuth, handleUpload, (req, res) => {
  const db = loadDb();
  const v = parseProduct(db, req.body);
  if (v.error) {
    if (req.file) removeImageFile('/uploads/' + req.file.filename);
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
  res.status(201).json(withCategory(db, product));
});

api.put('/products/:id', requireAuth, handleUpload, (req, res) => {
  const db = loadDb();
  const product = db.products.find((x) => x.id === Number(req.params.id));
  if (!product) {
    if (req.file) removeImageFile('/uploads/' + req.file.filename);
    return res.status(404).json({ error: 'Product not found.' });
  }
  const v = parseProduct(db, req.body);
  if (v.error) {
    if (req.file) removeImageFile('/uploads/' + req.file.filename);
    return res.status(400).json({ error: v.error });
  }

  Object.assign(product, v.value);
  if (req.file) {
    removeImageFile(product.image);
    product.image = '/uploads/' + req.file.filename;
  } else if (req.body.removeImage === 'true') {
    removeImageFile(product.image);
    product.image = null;
  }
  product.updatedAt = new Date().toISOString();
  saveDb(db);
  res.json(withCategory(db, product));
});

api.delete('/products/:id', requireAuth, (req, res) => {
  const db = loadDb();
  const idx = db.products.findIndex((x) => x.id === Number(req.params.id));
  if (idx === -1) return res.status(404).json({ error: 'Product not found.' });
  const [removed] = db.products.splice(idx, 1);
  removeImageFile(removed.image);
  saveDb(db);
  res.status(204).end();
});

/* ---- Fallbacks ---- */
api.use((req, res) => res.status(404).json({ error: 'Unknown API endpoint.' }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Something went wrong on the server.' });
});

loadDb(); // create db.json on first run
app.listen(PORT, () => {
  console.log(`Products app running at http://localhost:${PORT}`);
  if (!process.env.JWT_SECRET) console.log('Tip: set JWT_SECRET in the environment for real deployments.');
});
