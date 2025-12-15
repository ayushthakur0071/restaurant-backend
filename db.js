require("dotenv").config();
const mysql = require("mysql2/promise"); // ✅ IMPORTANT (see Fix #2)

const db = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  port: Number(process.env.DB_PORT), // ✅ FIXED
  waitForConnections: true,
  connectionLimit: 5,
  queueLimit: 0,
  ssl: {
    rejectUnauthorized: false
  }
});

module.exports = db;
