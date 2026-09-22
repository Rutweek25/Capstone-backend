const fs = require('fs');

if (fs.existsSync('D:\\')) {
  process.env.MONGOMS_DOWNLOAD_DIR = 'D:\\mongodb-binaries';
  process.env.MONGOMS_TMPDIR = 'D:\\mongodb-temp';
}

process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'test-secret-key-for-sdscc-unit-tests-2026';
process.env.DEMO_MODE = 'true';
