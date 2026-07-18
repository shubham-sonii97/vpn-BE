import mysql from 'mysql2/promise';
import { config } from '../config/env.js';

export const db = mysql.createPool({
  host: config.db.host,
  user: config.db.user,
  password: config.db.password,
  database: config.db.database,
  port: config.db.port,
});

// Called once at startup to surface connectivity problems early.
export async function assertDbConnection() {
  try {
    await db.query('SELECT 1');
    console.log('✅ MySQL connected successfully');
  } catch (err) {
    console.error('❌ MySQL connection failed:', err.message);
  }
}
