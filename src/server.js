const fs = require('fs');
const path = require('path');
const dotenv = require('dotenv');

// 1. Verify and load .env file before any application modules are imported
const envPath = path.join(__dirname, '../.env');
dotenv.config({ path: envPath });

if (fs.existsSync('D:\\')) {
  process.env.MONGOMS_DOWNLOAD_DIR = 'D:\\mongodb-binaries';
  process.env.MONGOMS_TMPDIR = 'D:\\mongodb-temp';
}

const PORT = process.env.PORT || 5000;

// 2. Safe Startup Diagnostics (Sanitized — NEVER leaks credentials, URIs, or secrets)
console.log('====================================================');
console.log('[CONFIG] SDSCC Runtime Configuration:');
console.log(`[CONFIG] Environment file loaded: ${path.resolve(envPath)}`);
console.log(`[CONFIG] NODE_ENV=${process.env.NODE_ENV || 'development'}`);
console.log(`[CONFIG] PORT=${PORT}`);
console.log(`[CONFIG] MONGODB_URI=${process.env.MONGODB_URI ? 'configured' : 'missing'}`);
console.log(`[CONFIG] ALLOW_MEMORY_DB_FALLBACK=${process.env.ALLOW_MEMORY_DB_FALLBACK || 'true'}`);
console.log(`[CONFIG] SEED_DEMO_DATA=${process.env.SEED_DEMO_DATA || 'false'}`);
console.log(`[CONFIG] GOOGLE_CLIENT_ID=${process.env.GOOGLE_CLIENT_ID ? 'configured' : 'missing'}`);
console.log(`[CONFIG] CLIENT_URL=${process.env.CLIENT_URL ? 'configured' : 'missing'}`);
console.log('====================================================');

// 3. Validate required environment variables before initializing the Express application
try {
  require('./config/validateEnv')();
} catch (e) {
  console.error(e.message);
  process.exit(1);
}

// 4. Initialize Express application
const app = require('./app');

const server = app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`[SERVER] Port ${PORT} is already in use by another process. Please free port ${PORT} or set a different PORT in .env.`);
  } else {
    console.error('[SERVER] Server error:', err.message);
  }
  process.exit(1);
});
