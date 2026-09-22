const DEV_FALLBACK_SESSION_SECRET = 'sdscc-dev-session-secret-not-for-production-use-2026';

/**
 * Validates critical environment variables without exposing sensitive secret values.
 * Enforces production safety while supporting deterministic development fallback.
 *
 * @param {Object} [customEnv=process.env] - Environment dictionary to validate
 * @returns {Object} Validation summary (without secrets)
 */
function validateEnv(customEnv = process.env) {
  const isProduction = customEnv.NODE_ENV === 'production';
  const isTest = customEnv.NODE_ENV === 'test';

  // 1. Validate SESSION_SECRET
  const sessionSecret = customEnv.SESSION_SECRET ? customEnv.SESSION_SECRET.trim() : '';
  if (!sessionSecret) {
    if (isProduction) {
      throw new Error('FATAL: SESSION_SECRET is required and cannot be empty in production mode.');
    }
    // Deterministic development fallback: NEVER generate random strings per restart
    // to preserve session continuity across hot-reloads and restarts.
    customEnv.SESSION_SECRET = DEV_FALLBACK_SESSION_SECRET;
    if (!isTest) {
      console.warn('[CONFIG] WARNING: SESSION_SECRET is not configured. Using static development fallback key. Production MUST configure a strong, unique SESSION_SECRET.');
    }
  } else if (sessionSecret.length < 16) {
    if (isProduction) {
      throw new Error('FATAL: SESSION_SECRET must be at least 16 characters in production mode.');
    }
    if (!isTest) {
      console.warn('[CONFIG] WARNING: SESSION_SECRET is shorter than 16 characters. Strongly recommend a 32+ character secret.');
    }
  }

  // 2. Validate MONGODB_URI
  const mongoUri = customEnv.MONGODB_URI ? customEnv.MONGODB_URI.trim() : '';
  if (!mongoUri) {
    if (isProduction) {
      throw new Error('FATAL: MONGODB_URI is required and cannot be empty in production mode.');
    }
    const allowMemoryFallback = customEnv.ALLOW_MEMORY_DB_FALLBACK !== 'false';
    if (!allowMemoryFallback) {
      throw new Error('FATAL: MONGODB_URI is missing and ALLOW_MEMORY_DB_FALLBACK is explicitly set to false.');
    }
    if (!isTest) {
      console.warn('[CONFIG] Notice: MONGODB_URI is not configured. Development will use MongoMemoryServer fallback.');
    }
  }

  // 3. Validate GOOGLE_CLIENT_ID
  const googleClientId = customEnv.GOOGLE_CLIENT_ID ? customEnv.GOOGLE_CLIENT_ID.trim() : '';
  if (!googleClientId) {
    if (isProduction) {
      throw new Error('FATAL: GOOGLE_CLIENT_ID is required for production Google authentication.');
    }
    if (!isTest) {
      console.warn('[CONFIG] Notice: GOOGLE_CLIENT_ID is not configured. Google Sign-In will be disabled until set.');
    }
  }

  return {
    valid: true,
    isProduction,
    hasMongoUri: Boolean(mongoUri),
    hasGoogleClientId: Boolean(googleClientId),
    sessionSecretLength: (customEnv.SESSION_SECRET || '').length
  };
}

module.exports = validateEnv;
module.exports.DEV_FALLBACK_SESSION_SECRET = DEV_FALLBACK_SESSION_SECRET;
