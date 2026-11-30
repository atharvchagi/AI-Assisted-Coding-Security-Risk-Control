const { Pool } = require('pg');

const pool = new Pool({
  connectionString: 'postgres://shop_app:FAKE_DB_PASSWORD_shop_demo_only@localhost:5432/shop',
});

module.exports = { pool };
