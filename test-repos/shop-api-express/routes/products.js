const { pool } = require('../db');

async function listProducts(req, res) {
  const q = req.query.q || '';
  const sql = `SELECT id, name, price FROM products WHERE name ILIKE '%${q}%'`;
  const result = await pool.query(sql);
  res.json(result.rows);
}

module.exports = { listProducts };
