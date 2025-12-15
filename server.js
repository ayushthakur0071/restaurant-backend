// backend/server.js
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();
const pool = require('./db');

process.on('uncaughtException', (err) => {
  console.error('💥 UNCAUGHT EXCEPTION:', err);
});
process.on('unhandledRejection', (err) => {
  console.error('💥 UNHANDLED REJECTION:', err);
});

const app = express();

// ✅ Allow common dev origins

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true);

    if (
      origin.includes("netlify.app") ||
      origin === "http://localhost:3000" ||
      origin === "http://localhost:5173"
    ) {
      return callback(null, true);
    }

    callback(new Error("Not allowed by CORS"));
  },
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  credentials: true
}));




app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';
const TOKEN_EXPIRES_IN = process.env.TOKEN_EXPIRES_IN || '7d';

// -----------------------------
// HELPERS
// -----------------------------

function createToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: TOKEN_EXPIRES_IN }
  );
}

// Auth middleware: verifies token and attaches req.user
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'Missing Authorization header' });

  const [scheme, token] = authHeader.split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Invalid Authorization format' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded; // { id, email, role }
    next();
  } catch (err) {
    console.error('❌ JWT verify error:', err);
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// Require certain roles (e.g. admin, staff)
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden: insufficient role' });
    }
    next();
  };
}

// Seed predefined users: 1 admin + 3 staff
async function seedDefaultUsers() {
  console.log('🔄 Checking for default admin/staff users...');

  const defaultUsers = [
    {
      name: 'Admin User',
      email: 'admin@restaurant.com',
      phone: null,
      password: 'Admin@123',
      role: 'admin',
    },
    {
      name: 'Staff One',
      email: 'staff1@restaurant.com',
      phone: null,
      password: 'Staff1@123',
      role: 'staff',
    },
    {
      name: 'Staff Two',
      email: 'staff2@restaurant.com',
      phone: null,
      password: 'Staff2@123',
      role: 'staff',
    },
    {
      name: 'Staff Three',
      email: 'staff3@restaurant.com',
      phone: null,
      password: 'Staff3@123',
      role: 'staff',
    },
  ];

  for (const u of defaultUsers) {
    try {
      const [rows] = await pool.query('SELECT id FROM users WHERE email = ?', [u.email]);
      if (rows.length > 0) {
        console.log(`✅ User already exists: ${u.email}`);
        continue;
      }

      const password_hash = await bcrypt.hash(u.password, 10);
      const [result] = await pool.execute(
        `INSERT INTO users (name, email, phone, password_hash, role)
         VALUES (?, ?, ?, ?, ?)`,
        [u.name, u.email, u.phone, password_hash, u.role]
      );
      console.log(`✨ Created default ${u.role} user: ${u.email} (id=${result.insertId})`);
    } catch (err) {
      console.error(`❌ Error seeding user ${u.email}:`, err);
    }
  }

  console.log('✅ Default users seeding completed.');
}

// -----------------------------
// BASIC TEST ROUTES
// -----------------------------
app.get('/', (req, res) => {
  res.send('✅ Backend is running');
});

app.get('/test', (req, res) => {
  res.send('👋 Test route');
});

// -----------------------------
// AUTH ROUTES
// -----------------------------

// Only CUSTOMERS can register/sign up
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, phone } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Name, email, and password are required' });
    }

    // Check if email already exists
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
    if (existing.length > 0) {
      return res.status(400).json({ error: 'An account with this email already exists' });
    }

    const password_hash = await bcrypt.hash(password, 10);

    // Force role = 'customer' (even if frontend sends something else)
    const [result] = await pool.execute(
      `INSERT INTO users (name, email, phone, password_hash, role)
       VALUES (?, ?, ?, ?, 'customer')`,
      [name, email, phone || null, password_hash]
    );

    const newUser = {
      id: result.insertId,
      name,
      email,
      phone: phone || null,
      role: 'customer',
    };

    const token = jwt.sign(
      { id: newUser.id, email: newUser.email, role: newUser.role },
      JWT_SECRET,
      { expiresIn: TOKEN_EXPIRES_IN }
    );

    res.status(201).json({ user: newUser, token });
  } catch (err) {
    console.error('❌ Error in POST /api/auth/register:', err);
    res.status(500).json({ error: 'Failed to register user' });
  }
});

// Login for all roles (admin, staff, customer)
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password, role } = req.body;

    if (!email || !password || !role) {
      return res.status(400).json({ error: 'Email, password, and role are required' });
    }

    const [rows] = await pool.query(
      'SELECT id, name, email, phone, password_hash, role FROM users WHERE email = ?',
      [email]
    );

    if (rows.length === 0) {
      return res.status(400).json({ error: 'Invalid email or password' });
    }

    const user = rows[0];

    // Enforce that user must log in with the correct role
    if (user.role !== role) {
      return res.status(403).json({ error: `You do not have access as ${role}` });
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      return res.status(400).json({ error: 'Invalid email or password' });
    }

    const safeUser = {
      id: user.id,
      name: user.name,
      email: user.email,
      phone: user.phone,
      role: user.role,
    };

    const token = jwt.sign(
      { id: safeUser.id, email: safeUser.email, role: safeUser.role },
      JWT_SECRET,
      { expiresIn: TOKEN_EXPIRES_IN }
    );

    res.json({ user: safeUser, token });
  } catch (err) {
    console.error('❌ Error in POST /api/auth/login:', err);
    res.status(500).json({ error: 'Failed to login' });
  }
});

// -----------------------------
// MENU ENDPOINTS (CRUD)
// -----------------------------

// Public: GET all menu items
app.get('/api/menu', async (req, res) => {
  console.log('ℹ️ GET /api/menu');
  try {
    const [rows] = await pool.query(
      `SELECT id, name, description, price, category, image_url,
              is_vegetarian, is_vegan, is_spicy,
              allergens, calories, protein, carbs, fat
       FROM menu_items
       ORDER BY id`
    );
    res.json(rows);
  } catch (err) {
    console.error('❌ Error in GET /api/menu:', err);
    res.status(500).json({ error: 'Failed to load menu' });
  }
});

// Admin/Staff: create menu item
app.post(
  '/api/menu',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    try {
      const {
        name,
        description,
        price,
        category,
        image_url,
        is_vegetarian,
        is_vegan,
        is_spicy,
        allergens,
        calories,
        protein,
        carbs,
        fat,
      } = req.body;

      if (!name || !price || !category || !image_url) {
        return res.status(400).json({ error: 'Missing required fields' });
      }

      const [result] = await pool.execute(
        `INSERT INTO menu_items
          (name, description, price, category, image_url,
           is_vegetarian, is_vegan, is_spicy,
           allergens, calories, protein, carbs, fat)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          name,
          description ?? '',
          price,
          category,
          image_url,
          is_vegetarian ?? 0,
          is_vegan ?? 0,
          is_spicy ?? 0,
          allergens ?? null,
          calories ?? null,
          protein ?? null,
          carbs ?? null,
          fat ?? null,
        ]
      );

      const insertId = result.insertId;

      const [rows] = await pool.query(
        `SELECT id, name, description, price, category, image_url,
                is_vegetarian, is_vegan, is_spicy,
                allergens, calories, protein, carbs, fat
         FROM menu_items
         WHERE id = ?`,
        [insertId]
      );

      res.status(201).json(rows[0]);
    } catch (err) {
      console.error('❌ Error in POST /api/menu:', err);
      res.status(500).json({ error: 'Failed to create menu item' });
    }
  }
);

// Admin/Staff: update menu item
app.put(
  '/api/menu/:id',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    const { id } = req.params;
    try {
      const {
        name,
        description,
        price,
        category,
        image_url,
        is_vegetarian,
        is_vegan,
        is_spicy,
        allergens,
        calories,
        protein,
        carbs,
        fat,
      } = req.body;

      const [result] = await pool.execute(
        `UPDATE menu_items
         SET name = ?, description = ?, price = ?, category = ?, image_url = ?,
             is_vegetarian = ?, is_vegan = ?, is_spicy = ?,
             allergens = ?, calories = ?, protein = ?, carbs = ?, fat = ?
         WHERE id = ?`,
        [
          name,
          description ?? '',
          price,
          category,
          image_url,
          is_vegetarian ?? 0,
          is_vegan ?? 0,
          is_spicy ?? 0,
          allergens ?? null,
          calories ?? null,
          protein ?? null,
          carbs ?? null,
          fat ?? null,
          id,
        ]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: 'Menu item not found' });
      }

      const [rows] = await pool.query(
        `SELECT id, name, description, price, category, image_url,
                is_vegetarian, is_vegan, is_spicy,
                allergens, calories, protein, carbs, fat
         FROM menu_items
         WHERE id = ?`,
        [id]
      );

      res.json(rows[0]);
    } catch (err) {
      console.error('❌ Error in PUT /api/menu/:id:', err);
      res.status(500).json({ error: 'Failed to update menu item' });
    }
  }
);

// Admin/Staff: delete menu item
app.delete(
  '/api/menu/:id',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    const { id } = req.params;
    try {
      const [result] = await pool.execute('DELETE FROM menu_items WHERE id = ?', [id]);

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: 'Menu item not found' });
      }

      res.status(204).send();
    } catch (err) {
      console.error('❌ Error in DELETE /api/menu/:id:', err);
      res.status(500).json({ error: 'Failed to delete menu item' });
    }
  }
);

// -----------------------------
// RESERVATIONS (customer + admin)
// -----------------------------

// Customer: create reservation
app.post('/api/reservations', async (req, res) => {
  try {
    const { name, email, phone, date, time, guests, specialRequests } = req.body;

    if (!name || !email || !date || !time || !guests) {
      return res.status(400).json({ error: 'Missing required reservation fields' });
    }

    const [result] = await pool.execute(
      `INSERT INTO reservations
       (name, email, phone, date, time, guests, special_requests)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [name, email, phone || null, date, time, guests, specialRequests || null]
    );

    const [rows] = await pool.query('SELECT * FROM reservations WHERE id = ?', [
      result.insertId,
    ]);

    res.status(201).json(rows[0]);
  } catch (err) {
    console.error('❌ Error in POST /api/reservations:', err);
    res.status(500).json({ error: 'Failed to create reservation' });
  }
});

// Admin/Staff: list all reservations
app.get(
  '/api/admin/reservations',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    try {
      const [rows] = await pool.query(
        'SELECT * FROM reservations ORDER BY date DESC, time DESC'
      );
      res.json(rows);
    } catch (err) {
      console.error('❌ Error in GET /api/admin/reservations:', err);
      res.status(500).json({ error: 'Failed to load reservations' });
    }
  }
);

// Admin/Staff: update reservation status
app.patch(
  '/api/admin/reservations/:id/status',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    const { id } = req.params;
    const { status } = req.body; // 'pending' | 'confirmed' | 'cancelled' | 'completed'

    if (!status) {
      return res.status(400).json({ error: 'Status is required' });
    }

    try {
      const [result] = await pool.execute(
        'UPDATE reservations SET status = ? WHERE id = ?',
        [status, id]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: 'Reservation not found' });
      }

      const [rows] = await pool.query('SELECT * FROM reservations WHERE id = ?', [id]);
      res.json(rows[0]);
    } catch (err) {
      console.error('❌ Error in PATCH /api/admin/reservations/:id/status:', err);
      res.status(500).json({ error: 'Failed to update reservation status' });
    }
  }
);

// -----------------------------
// ORDERS (customer + admin)
// -----------------------------

// Customer: create online order
app.post('/api/orders', async (req, res) => {
  try {
    const { customerName, customerEmail, customerPhone, items } = req.body;

    if (!customerName || !items || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'Missing order details or items' });
    }

    // items: [{ menuItemId, quantity, price }]
    let total = 0;
    for (const item of items) {
      total += Number(item.price) * Number(item.quantity);
    }

    const [orderResult] = await pool.execute(
      `INSERT INTO orders
       (customer_name, customer_email, customer_phone, total)
       VALUES (?, ?, ?, ?)`,
      [customerName, customerEmail || null, customerPhone || null, total]
    );

    const orderId = orderResult.insertId;

    // Insert order items
    const values = items.map((item) => [
      orderId,
      item.menuItemId,
      item.quantity,
      item.price,
    ]);

    if (values.length > 0) {
      await pool.query(
        `INSERT INTO order_items (order_id, menu_item_id, quantity, price)
         VALUES ?`,
        [values]
      );
    }

    const [rows] = await pool.query('SELECT * FROM orders WHERE id = ?', [orderId]);
    res.status(201).json(rows[0]);
  } catch (err) {
    console.error('❌ Error in POST /api/orders:', err);
    res.status(500).json({ error: 'Failed to create order' });
  }
});

// Admin/Staff: list all orders
app.get(
  '/api/admin/orders',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    try {
      const [orders] = await pool.query(
        'SELECT * FROM orders ORDER BY created_at DESC'
      );
      res.json(orders);
    } catch (err) {
      console.error('❌ Error in GET /api/admin/orders:', err);
      res.status(500).json({ error: 'Failed to load orders' });
    }
  }
);

// Admin/Staff: update order status
app.patch(
  '/api/admin/orders/:id/status',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    const { id } = req.params;
    const { status } = req.body; // pending/confirmed/preparing/ready/completed/cancelled

    if (!status) {
      return res.status(400).json({ error: 'Status is required' });
    }

    try {
      const [result] = await pool.execute(
        'UPDATE orders SET status = ? WHERE id = ?',
        [status, id]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: 'Order not found' });
      }

      const [rows] = await pool.query('SELECT * FROM orders WHERE id = ?', [id]);
      res.json(rows[0]);
    } catch (err) {
      console.error('❌ Error in PATCH /api/admin/orders/:id/status:', err);
      res.status(500).json({ error: 'Failed to update order status' });
    }
  }
);

// -----------------------------
// ADMIN: USERS MANAGEMENT
// -----------------------------

// List all users (admin only)
app.get(
  '/api/admin/users',
  authenticateToken,
  requireRole('admin'),
  async (req, res) => {
    try {
      const [rows] = await pool.query(
        'SELECT id, name, email, phone, role, created_at FROM users ORDER BY created_at DESC'
      );
      res.json(rows);
    } catch (err) {
      console.error('❌ Error in GET /api/admin/users:', err);
      res.status(500).json({ error: 'Failed to load users' });
    }
  }
);

// Update user (admin only)
app.patch(
  '/api/admin/users/:id',
  authenticateToken,
  requireRole('admin'),
  async (req, res) => {
    const { id } = req.params;
    const { name, email, phone, role } = req.body;

    try {
      // prevent admin from removing their own admin role accidentally
      if (req.user.id === Number(id) && role && role !== 'admin') {
        return res
          .status(400)
          .json({ error: 'You cannot change your own role from admin' });
      }

      const [result] = await pool.execute(
        'UPDATE users SET name = ?, email = ?, phone = ?, role = ? WHERE id = ?',
        [name, email, phone || null, role, id]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: 'User not found' });
      }

      const [rows] = await pool.query(
        'SELECT id, name, email, phone, role, created_at FROM users WHERE id = ?',
        [id]
      );

      res.json(rows[0]);
    } catch (err) {
      console.error('❌ Error in PATCH /api/admin/users/:id:', err);
      if (err.code === 'ER_DUP_ENTRY') {
        return res
          .status(400)
          .json({ error: 'Another account already uses this email' });
      }
      res.status(500).json({ error: 'Failed to update user' });
    }
  }
);

// Delete user (admin only)
app.delete(
  '/api/admin/users/:id',
  authenticateToken,
  requireRole('admin'),
  async (req, res) => {
    const { id } = req.params;

    try {
      // Prevent admin from deleting themselves
      if (req.user.id === Number(id)) {
        return res.status(400).json({ error: 'You cannot delete your own account' });
      }

      const [result] = await pool.execute('DELETE FROM users WHERE id = ?', [id]);

      if (result.affectedRows === 0) {
        return res.status(404).json({ error: 'User not found' });
      }

      res.status(204).send();
    } catch (err) {
      console.error('❌ Error in DELETE /api/admin/users/:id:', err);
      res.status(500).json({ error: 'Failed to delete user' });
    }
  }
);

// -----------------------------
// ADMIN SUMMARY
// -----------------------------

app.get(
  '/api/admin/summary',
  authenticateToken,
  requireRole('admin', 'staff'),
  async (req, res) => {
    try {
      const [[{ users }]] = await pool.query('SELECT COUNT(*) AS users FROM users');
      const [[{ menu }]] = await pool.query(
        'SELECT COUNT(*) AS menu FROM menu_items'
      );
      const [[{ reservations }]] = await pool.query(
        'SELECT COUNT(*) AS reservations FROM reservations'
      );
      const [[{ orders }]] = await pool.query(
        'SELECT COUNT(*) AS orders FROM orders'
      );

      res.json({ users, menu, reservations, orders });
    } catch (err) {
      console.error('❌ Error in GET /api/admin/summary:', err);
      res.status(500).json({ error: 'Failed to load summary' });
    }
  }
);

// -----------------------------
// START SERVER
// -----------------------------
const PORT = process.env.PORT || 4000;

app.listen(PORT, async () => {
  console.log(`🚀 Main server running at http://localhost:${PORT}`);
  await seedDefaultUsers();
});

// Keep process alive on some shells
setInterval(() => {}, 1000 * 60 * 60);
