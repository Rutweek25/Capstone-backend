const mongoose = require('mongoose');
const fs = require('fs');
const seedData = require('./seedData');

if (fs.existsSync('D:\\')) {
  process.env.MONGOMS_DOWNLOAD_DIR = 'D:\\mongodb-binaries';
  process.env.MONGOMS_TMPDIR = 'D:\\mongodb-temp';
}

let mongoMemoryServerInstance = null;
let isConnecting = false;
let isShuttingDown = false;
let shutdownRegistered = false;

let dbStatus = {
  connected: false,
  isMemoryFallback: false,
  type: 'unconnected',
  message: 'Connecting...'
};

/**
 * Connects to MongoDB Atlas cluster with configurable timeouts,
 * sanitized error logging, strict production safety, and optional
 * developer MongoMemoryServer fallback.
 */
const connectDB = async () => {
  // Do not interfere with isolated test runners managing their own connections
  if (process.env.NODE_ENV === 'test') {
    return;
  }

  // Connection Guard: Prevent duplicate connection attempts when connected or in-flight
  if (mongoose.connection.readyState === 1) {
    return;
  }
  if (isConnecting) {
    return;
  }

  isConnecting = true;

  const serverSelectionTimeoutMS =
    parseInt(process.env.MONGODB_SERVER_SELECTION_TIMEOUT_MS, 10) || 15000;
  const connectTimeoutMS =
    parseInt(process.env.MONGODB_CONNECT_TIMEOUT_MS, 10) || 15000;

  const uri = process.env.MONGODB_URI ? process.env.MONGODB_URI.trim() : '';
  let connected = false;

  // 1. Attempt primary MongoDB Atlas cluster if URI is configured
  if (uri) {
    try {
      await mongoose.connect(uri, {
        useNewUrlParser: true,
        useUnifiedTopology: true,
        serverSelectionTimeoutMS,
        connectTimeoutMS
      });

      console.log('MongoDB connected successfully');
      connected = true;
      dbStatus = {
        connected: true,
        isMemoryFallback: false,
        type: 'atlas-live',
        message: 'Connected to live MongoDB cluster'
      };

      isConnecting = false;

      // Execute safe seed check (skips if existing or if SEED_DEMO_DATA=false)
      await seedData();
      registerGracefulShutdown();
      return;
    } catch (err) {
      // 2. Sanitized Detailed Error Logging: NEVER leak credentials, URIs, or secrets
      const sanitizeString = (str) => {
        if (!str) return str;
        return String(str)
          .replace(/\/\/[^:]+:[^@]+@/g, '//<CREDENTIALS_REDACTED>@')
          .replace(/(password|secret|key)=[^&]+/gi, '$1=<REDACTED>');
      };

      let serverErrors = [];
      if (err.reason && err.reason.servers) {
        for (const [serverAddr, serverDesc] of err.reason.servers.entries()) {
          if (serverDesc.error) {
            serverErrors.push({
              server: serverAddr,
              type: serverDesc.type,
              error: sanitizeString(serverDesc.error.message)
            });
          }
        }
      }

      let category = 'GENERAL DRIVER / NETWORK ERROR';
      const combinedMsg = (err.message + ' ' + (err.reason?.message || '') + ' ' + JSON.stringify(serverErrors)).toLowerCase();
      if (combinedMsg.includes('alert number 80') || combinedMsg.includes('whitelist') || combinedMsg.includes('ssl routines')) {
        category = 'ATLAS NETWORK ACCESS (IP Whitelist Issue — Current public IP is not in Atlas IP Access List)';
      } else if (combinedMsg.includes('auth') || combinedMsg.includes('bad auth')) {
        category = 'AUTHENTICATION FAILURE (Invalid database username or password)';
      } else if (combinedMsg.includes('enotfound') || combinedMsg.includes('dns') || combinedMsg.includes('querysrv')) {
        category = 'DNS / SRV RESOLUTION FAILURE (Cluster hostname unreachable)';
      } else if (combinedMsg.includes('etimedout') || combinedMsg.includes('timed out')) {
        category = 'NETWORK TIMEOUT (Port 27017 unreachable or firewall blocked)';
      }

      const sanitizedError = {
        name: err.name,
        message: sanitizeString(err.message),
        code: err.code || null,
        codeName: err.codeName || null,
        reasonName: err.reason?.name || null,
        reasonMessage: err.reason?.message ? sanitizeString(err.reason.message) : null,
        serverErrors: serverErrors.length ? serverErrors : undefined,
        category,
        attempted: 'MongoDB Atlas'
      };
      console.error('MongoDB Atlas connection failed:', sanitizedError);
    }
  }

  // 3. Fallback Policy Enforcement
  if (!connected) {
    // CRITICAL SECURITY REQUIREMENT:
    // Production MUST NEVER silently fall back to MongoMemoryServer under any circumstances.
    if (process.env.NODE_ENV === 'production') {
      const errorMsg = 'FATAL: MongoDB connection failed in production mode. Refusing to start with in-memory fallback.';
      console.error(errorMsg);
      dbStatus = {
        connected: false,
        isMemoryFallback: false,
        type: 'error',
        message: errorMsg
      };
      isConnecting = false;
      throw new Error(errorMsg);
    }

    // In development mode, check whether fallback is explicitly allowed
    const allowMemoryFallback = process.env.ALLOW_MEMORY_DB_FALLBACK !== 'false';
    if (!allowMemoryFallback) {
      const errorMsg = 'MongoDB Atlas connection failed and ALLOW_MEMORY_DB_FALLBACK is set to false. Server running without database.';
      console.error('[DB]', errorMsg);
      dbStatus = {
        connected: false,
        isMemoryFallback: false,
        type: 'error',
        message: errorMsg
      };
      isConnecting = false;
      // In development, don't crash — let the server stay alive so
      // the developer can fix .env or whitelist their IP without
      // triggering a nodemon crash loop.
      return;
    }

    // 4. Development-only MongoMemoryServer fallback
    try {
      console.warn('[DB] Development fallback: Starting isolated local MongoMemoryServer instance...');
      const { MongoMemoryServer } = require('mongodb-memory-server');
      const createOptions = {};
      if (fs.existsSync('D:\\')) {
        const dbDir = 'D:\\mongodb-temp\\db';
        if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
        createOptions.instance = { dbPath: dbDir };
      }

      if (!mongoMemoryServerInstance) {
        mongoMemoryServerInstance = await MongoMemoryServer.create(createOptions);
      }

      const memUri = mongoMemoryServerInstance.getUri();
      await mongoose.connect(memUri, {
        useNewUrlParser: true,
        useUnifiedTopology: true
      });

      console.log('Local MongoDB Memory Server connected successfully');
      dbStatus = {
        connected: true,
        isMemoryFallback: true,
        type: 'memory-fallback',
        message: 'Running in Local Demo/Fallback Mode (MongoMemoryServer)'
      };

      isConnecting = false;
      await seedData();
      registerGracefulShutdown();
    } catch (fallbackErr) {
      console.error('MongoMemoryServer fallback failed:', {
        name: fallbackErr.name,
        message: fallbackErr.message
      });
      dbStatus = {
        connected: false,
        isMemoryFallback: false,
        type: 'error',
        message: fallbackErr.message
      };
      isConnecting = false;
      throw fallbackErr;
    }
  }
};

/**
 * Register process termination listeners for graceful cleanup
 */
function registerGracefulShutdown() {
  if (shutdownRegistered || process.env.NODE_ENV === 'test') {
    return;
  }
  shutdownRegistered = true;

  const handleShutdown = async (signal) => {
    if (isShuttingDown) return;
    isShuttingDown = true;
    console.log(`\n[DB] Received ${signal}. Gracefully closing database connections...`);
    try {
      if (mongoose.connection.readyState !== 0) {
        await mongoose.connection.close();
      }
      if (mongoMemoryServerInstance) {
        await mongoMemoryServerInstance.stop();
        mongoMemoryServerInstance = null;
      }
      console.log('[DB] Database connections closed cleanly.');
      process.exit(0);
    } catch (err) {
      console.error('[DB] Error during database shutdown:', err.message);
      process.exit(1);
    }
  };

  process.once('SIGINT', () => handleShutdown('SIGINT'));
  process.once('SIGTERM', () => handleShutdown('SIGTERM'));
}

connectDB.getDbStatus = () => ({ ...dbStatus });
connectDB.setDbStatusForTest = (newStatus) => { dbStatus = { ...newStatus }; };
connectDB.resetStateForTest = () => {
  isConnecting = false;
  isShuttingDown = false;
  mongoMemoryServerInstance = null;
  dbStatus = {
    connected: false,
    isMemoryFallback: false,
    type: 'unconnected',
    message: 'Connecting...'
  };
};

module.exports = connectDB;
