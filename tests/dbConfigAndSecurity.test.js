process.env.NODE_ENV = 'test';

const mongoose = require('mongoose');
const validateEnv = require('../src/config/validateEnv');
const connectDB = require('../src/config/db');
const seedData = require('../src/config/seedData');
const Project = require('../src/models/Project');

describe('SDSCC MongoDB Configuration, Security & Hardening Test Suite', () => {
  const originalEnv = { ...process.env };

  afterEach(() => {
    process.env = { ...originalEnv };
    jest.restoreAllMocks();
    connectDB.resetStateForTest();
  });

  // =========================================================================
  // 1. ENVIRONMENT & SECRET VALIDATION TESTS
  // =========================================================================
  describe('1. Environment & Secret Validation (validateEnv)', () => {
    it('throws fatal error when MONGODB_URI is missing in production mode', () => {
      const testEnv = {
        NODE_ENV: 'production',
        SESSION_SECRET: 'long-enough-production-secret-32-chars-ok',
        GOOGLE_CLIENT_ID: 'google-client-id-ok.apps.googleusercontent.com',
        MONGODB_URI: ''
      };

      expect(() => validateEnv(testEnv)).toThrow(/FATAL: MONGODB_URI is required/);
    });

    it('allows missing MONGODB_URI in development mode when memory fallback is enabled', () => {
      const testEnv = {
        NODE_ENV: 'development',
        SESSION_SECRET: 'any-secret',
        MONGODB_URI: '',
        ALLOW_MEMORY_DB_FALLBACK: 'true'
      };

      const res = validateEnv(testEnv);
      expect(res.valid).toBe(true);
      expect(res.hasMongoUri).toBe(false);
    });

    it('throws fatal error when MONGODB_URI is missing in development mode and ALLOW_MEMORY_DB_FALLBACK is false', () => {
      const testEnv = {
        NODE_ENV: 'development',
        SESSION_SECRET: 'any-secret',
        MONGODB_URI: '',
        ALLOW_MEMORY_DB_FALLBACK: 'false'
      };

      expect(() => validateEnv(testEnv)).toThrow(/ALLOW_MEMORY_DB_FALLBACK is explicitly set to false/);
    });

    it('rejects empty SESSION_SECRET in production mode', () => {
      const testEnv = {
        NODE_ENV: 'production',
        MONGODB_URI: 'mongodb+srv://user:pass@cluster.mongodb.net/db',
        GOOGLE_CLIENT_ID: 'google-id.apps.googleusercontent.com',
        SESSION_SECRET: ''
      };

      expect(() => validateEnv(testEnv)).toThrow(/FATAL: SESSION_SECRET is required/);
    });

    it('rejects short SESSION_SECRET (< 16 characters) in production mode', () => {
      const testEnv = {
        NODE_ENV: 'production',
        MONGODB_URI: 'mongodb+srv://user:pass@cluster.mongodb.net/db',
        GOOGLE_CLIENT_ID: 'google-id.apps.googleusercontent.com',
        SESSION_SECRET: 'short-secret'
      };

      expect(() => validateEnv(testEnv)).toThrow(/at least 16 characters/);
    });

    it('provides deterministic static development fallback for SESSION_SECRET when missing in development', () => {
      const testEnv = {
        NODE_ENV: 'development',
        MONGODB_URI: 'mongodb://localhost:27017/db',
        SESSION_SECRET: ''
      };

      validateEnv(testEnv);
      expect(testEnv.SESSION_SECRET).toBe(validateEnv.DEV_FALLBACK_SESSION_SECRET);
      expect(testEnv.SESSION_SECRET).toBe('sdscc-dev-session-secret-not-for-production-use-2026');
    });

    it('rejects missing GOOGLE_CLIENT_ID in production mode', () => {
      const testEnv = {
        NODE_ENV: 'production',
        MONGODB_URI: 'mongodb+srv://user:pass@cluster.mongodb.net/db',
        SESSION_SECRET: 'long-enough-production-secret-32-chars-ok',
        GOOGLE_CLIENT_ID: ''
      };

      expect(() => validateEnv(testEnv)).toThrow(/FATAL: GOOGLE_CLIENT_ID is required/);
    });
  });

  // =========================================================================
  // 2. MONGODB CONNECTION, TIMEOUTS & FALLBACK POLICY
  // =========================================================================
  describe('2. MongoDB Connection & Fallback Policy (connectDB)', () => {
    it('passes configurable timeouts (serverSelectionTimeoutMS and connectTimeoutMS) to mongoose.connect', async () => {
      process.env.NODE_ENV = 'development';
      process.env.MONGODB_URI = 'mongodb+srv://cluster.example.com/testdb';
      process.env.MONGODB_SERVER_SELECTION_TIMEOUT_MS = '18000';
      process.env.MONGODB_CONNECT_TIMEOUT_MS = '18000';

      const spyMongooseConnect = jest.spyOn(mongoose, 'connect').mockResolvedValueOnce(true);

      await connectDB();

      expect(spyMongooseConnect).toHaveBeenCalledWith(
        'mongodb+srv://cluster.example.com/testdb',
        expect.objectContaining({
          serverSelectionTimeoutMS: 18000,
          connectTimeoutMS: 18000
        })
      );

      const status = connectDB.getDbStatus();
      expect(status.connected).toBe(true);
      expect(status.isMemoryFallback).toBe(false);
      expect(status.type).toBe('atlas-live');
    });

    it('CRITICAL: In production mode, Atlas connection failure throws fatal error and NEVER starts MongoMemoryServer', async () => {
      process.env.NODE_ENV = 'production';
      process.env.MONGODB_URI = 'mongodb+srv://cluster.example.com/testdb';
      process.env.ALLOW_MEMORY_DB_FALLBACK = 'true'; // Should be completely IGNORED in production

      jest.spyOn(mongoose, 'connect').mockRejectedValueOnce(new Error('Atlas unreachable (TLS handshake failure)'));
      const spyConsoleError = jest.spyOn(console, 'error').mockImplementation(() => {});

      await expect(connectDB()).rejects.toThrow(/FATAL: MongoDB connection failed in production mode/);

      const status = connectDB.getDbStatus();
      expect(status.connected).toBe(false);
      expect(status.isMemoryFallback).toBe(false);
      expect(status.type).toBe('error');
    });

    it('In development mode with ALLOW_MEMORY_DB_FALLBACK=false, Atlas failure throws fatal error without falling back', async () => {
      process.env.NODE_ENV = 'development';
      process.env.MONGODB_URI = 'mongodb+srv://cluster.example.com/testdb';
      process.env.ALLOW_MEMORY_DB_FALLBACK = 'false';

      jest.spyOn(mongoose, 'connect').mockRejectedValueOnce(new Error('Connection timed out'));
      jest.spyOn(console, 'error').mockImplementation(() => {});

      await expect(connectDB()).rejects.toThrow(/ALLOW_MEMORY_DB_FALLBACK is set to false/);

      const status = connectDB.getDbStatus();
      expect(status.connected).toBe(false);
      expect(status.isMemoryFallback).toBe(false);
      expect(status.type).toBe('error');
    });

    it('In development mode, Atlas failure falls back to MongoMemoryServer and sets isMemoryFallback=true', async () => {
      process.env.NODE_ENV = 'development';
      process.env.MONGODB_URI = 'mongodb+srv://cluster.example.com/testdb';
      process.env.ALLOW_MEMORY_DB_FALLBACK = 'true';

      const memUri = 'mongodb://127.0.0.1:54321/mock-memory-db';

      // First call (Atlas) fails, second call (MemoryServer) succeeds
      jest.spyOn(mongoose, 'connect')
        .mockRejectedValueOnce(new Error('Atlas cluster unreachable'))
        .mockResolvedValueOnce(true);

      jest.spyOn(console, 'error').mockImplementation(() => {});
      jest.spyOn(console, 'warn').mockImplementation(() => {});

      // Mock MongoMemoryServer.create
      const { MongoMemoryServer } = require('mongodb-memory-server');
      jest.spyOn(MongoMemoryServer, 'create').mockResolvedValueOnce({
        getUri: () => memUri,
        stop: jest.fn().mockResolvedValue(true)
      });

      await connectDB();

      const status = connectDB.getDbStatus();
      expect(status.connected).toBe(true);
      expect(status.isMemoryFallback).toBe(true);
      expect(status.type).toBe('memory-fallback');
    });

    it('sanitizes error logging and NEVER prints MONGODB_URI or passwords when Atlas connection fails', async () => {
      process.env.NODE_ENV = 'development';
      const sensitivePassword = 'SuperSecretDbPassword123!';
      const sensitiveUri = `mongodb+srv://dbuser:${sensitivePassword}@sensitive-cluster.mongodb.net/sdscc_prod`;
      process.env.MONGODB_URI = sensitiveUri;
      process.env.ALLOW_MEMORY_DB_FALLBACK = 'false';

      const atlasErr = new Error('Could not connect to any servers');
      atlasErr.name = 'MongoServerSelectionError';
      atlasErr.code = 13053;
      atlasErr.codeName = 'HostUnreachable';

      jest.spyOn(mongoose, 'connect').mockRejectedValueOnce(atlasErr);
      const spyError = jest.spyOn(console, 'error').mockImplementation(() => {});

      await expect(connectDB()).rejects.toThrow();

      // Check all logged arguments to console.error
      const loggedCalls = spyError.mock.calls.flat();
      for (const callArg of loggedCalls) {
        const str = typeof callArg === 'object' ? JSON.stringify(callArg) : String(callArg);
        expect(str).not.toContain(sensitivePassword);
        expect(str).not.toContain(sensitiveUri);
      }

      // Verify sanitized structure was logged
      const sanitizedPayload = spyError.mock.calls.find(call => call[0] === 'MongoDB Atlas connection failed:');
      expect(sanitizedPayload).toBeDefined();
      expect(sanitizedPayload[1]).toEqual(expect.objectContaining({
        name: 'MongoServerSelectionError',
        message: 'Could not connect to any servers',
        code: 13053,
        codeName: 'HostUnreachable',
        attempted: 'MongoDB Atlas'
      }));
    });
  });

  // =========================================================================
  // 3. SEED DATA PROTECTION & GOVERNANCE
  // =========================================================================
  describe('3. Seed Data Protection (seedData)', () => {
    it('skips demo seeding when SEED_DEMO_DATA is not "true"', async () => {
      process.env.SEED_DEMO_DATA = 'false';
      const spyCount = jest.spyOn(Project, 'countDocuments');

      await seedData();

      // Should not even query Project counts when seeding is disabled
      expect(spyCount).not.toHaveBeenCalled();
    });

    it('skips demo seeding when projects already exist in the database even if SEED_DEMO_DATA=true', async () => {
      process.env.SEED_DEMO_DATA = 'true';
      jest.spyOn(Project, 'countDocuments').mockResolvedValueOnce(5);
      const spyCreate = jest.spyOn(Project, 'create');

      await seedData();

      expect(spyCreate).not.toHaveBeenCalled();
    });
  });
});
