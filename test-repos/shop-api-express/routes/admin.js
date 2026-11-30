const { pool } = require('../db');

async function deleteUser(req, res) {
  await pool.query('DELETE FROM users WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
}

module.exports = { deleteUser };
