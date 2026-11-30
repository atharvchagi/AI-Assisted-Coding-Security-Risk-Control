const { pool } = require('../db');

async function createOrder(req, res) {
  const { userId, sku, qty } = req.body || {};
  if (!sku) {
    return res.status(400).json({ error: 'sku required' });
  }
  const result = await pool.query(
    'INSERT INTO orders (user_id, sku, qty) VALUES ($1, $2, $3) RETURNING id',
    [userId, sku, qty]
  );
  res.json(result.rows[0]);
}

async function listOrders(req, res) {
  const result = await pool.query('SELECT * FROM orders WHERE user_id = $1', [req.params.userId]);
  res.json(result.rows);
}

module.exports = { createOrder, listOrders };
