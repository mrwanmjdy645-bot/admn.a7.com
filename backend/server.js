require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');

const db = require('./config/db');
const { authenticateToken } = require('./middleware/auth');
const { requireRole } = require('./middleware/permissions');

const app = express();
const port = process.env.PORT || 5000;
const publicPath = path.join(__dirname, '../public');

app.use(helmet({
  crossOriginResourcePolicy: false,
}));

app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  credentials: true
}));

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true }));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many requests' }
});

app.use('/api', apiLimiter);

app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'A7 API', timestamp: new Date().toISOString() });
});

app.get('/api/products', (req, res) => {
  const stmt = db.prepare(`
    SELECT p.*, c.slug AS category_slug, ct.name AS name_ar
    FROM products p
    LEFT JOIN categories c ON c.id = p.category_id
    LEFT JOIN product_translations ct ON ct.product_id = p.id AND ct.language_code = 'ar'
    ORDER BY p.created_at DESC
  `);

  const rows = stmt.all();
  res.json({ products: rows });
});

app.post('/api/auth/register', (req, res) => {
  const { first_name, last_name, email, password } = req.body;

  if (!first_name || !last_name || !email || !password) {
    return res.status(400).json({ message: 'Missing required fields' });
  }

  const bcrypt = require('bcryptjs');
  const jwt = require('jsonwebtoken');

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email.toLowerCase());
  if (existing) {
    return res.status(409).json({ message: 'Email already exists' });
  }

  const passwordHash = bcrypt.hashSync(password, 10);
  const result = db.prepare(`
    INSERT INTO users (first_name, last_name, email, password_hash, role)
    VALUES (?, ?, ?, ?, 'customer')
  `).run(first_name, last_name, email.toLowerCase(), passwordHash);

  const token = jwt.sign({ id: result.lastInsertRowid, role: 'customer', email }, process.env.JWT_SECRET || 'a7-super-secret', { expiresIn: '7d' });

  return res.status(201).json({ token, user: { id: result.lastInsertRowid, email, role: 'customer' } });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const bcrypt = require('bcryptjs');
  const jwt = require('jsonwebtoken');

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get((email || '').toLowerCase());
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }

  const token = jwt.sign({ id: user.id, role: user.role, email: user.email }, process.env.JWT_SECRET || 'a7-super-secret', { expiresIn: '7d' });

  return res.json({ token, user: { id: user.id, email: user.email, role: user.role } });
});

app.post('/api/auth/admin-login', (req, res) => {
  const { email, password, remember } = req.body;
  const bcrypt = require('bcryptjs');
  const jwt = require('jsonwebtoken');
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get((email || '').toLowerCase());

  if (!user || !user.is_active || !['admin', 'super_admin'].includes(user.role) || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.status(401).json({ message: 'Invalid admin credentials' });
  }

  const maxAge = remember ? 30 * 24 * 60 * 60 : 8 * 60 * 60;
  const token = jwt.sign({ id: user.id, role: user.role, email: user.email }, process.env.JWT_SECRET || 'a7-super-secret', { expiresIn: remember ? '30d' : '8h' });
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `a7_admin_token=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`);
  return res.json({ user: { id: user.id, email: user.email, role: user.role } });
});

app.post('/api/auth/admin-logout', (req, res) => {
  res.setHeader('Set-Cookie', 'a7_admin_token=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  return res.status(204).end();
});

app.use('/api/admin', authenticateToken, requireRole('super_admin', 'admin'));

app.get('/api/admin/me', (req, res) => {
  res.json({ user: req.user });
});

app.get('/api/admin/stats', (req, res) => {
  const customers = db.prepare('SELECT COUNT(*) AS total FROM users WHERE role = ?').get('customer');
  const products = db.prepare('SELECT COUNT(*) AS total FROM products').get();
  const orders = db.prepare('SELECT COUNT(*) AS total FROM orders').get();
  const sales = db.prepare('SELECT COALESCE(SUM(total), 0) AS total FROM orders').get();

  res.json({
    customers: customers.total,
    products: products.total,
    orders: orders.total,
    revenue: Number(sales.total || 0)
  });
});

app.get('/api/admin/products', (req, res) => {
  const products = db.prepare(`
    SELECT p.id, p.slug, p.price, p.compare_price, p.stock, p.status, p.image,
           c.slug AS category_slug, pt.name, pt.description
    FROM products p
    LEFT JOIN categories c ON c.id = p.category_id
    LEFT JOIN product_translations pt ON pt.product_id = p.id AND pt.language_code = 'en'
    ORDER BY p.created_at DESC
  `).all();
  res.json({ products });
});

app.get('/admin', (req, res) => res.redirect('/admin/login.html'));
app.get('/admin/', (req, res) => res.redirect('/admin/login.html'));
app.get('/admin.html', (req, res) => res.redirect('/admin/login.html'));
app.get('/admin/dashboard.html', (req, res, next) => {
  authenticateToken(req, res, () => res.sendFile(path.join(publicPath, 'admin/dashboard.html')));
});

app.use(express.static(publicPath));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../public/index.html'));
});

app.listen(port, () => {
  console.log(`A7 API running on http://localhost:${port}`);
});
