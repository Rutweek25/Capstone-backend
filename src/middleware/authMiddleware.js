const jwt = require('jsonwebtoken');
const User = require('../models/User');
const Session = require('../models/Session');

const SESSION_COOKIE_NAME = 'sdscc_session';

/**
 * Extract session token from HttpOnly cookie or Authorization header
 */
function extractToken(req) {
  if (req.cookies && req.cookies[SESSION_COOKIE_NAME]) {
    return req.cookies[SESSION_COOKIE_NAME];
  }
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.substring(7).trim();
  }
  return null;
}

/**
 * Require valid authenticated user session with server-side revocation check
 */
async function requireAuth(req, res, next) {
  try {
    const rawToken = extractToken(req);
    if (!rawToken) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Authentication required. Please sign in.' 
      });
    }

    const secret = process.env.SESSION_SECRET || 'sdscc-secure-session-secret-dev-fallback-key';
    let decoded;
    try {
      decoded = jwt.verify(rawToken, secret);
    } catch (jwtErr) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Your session is invalid or has expired. Please sign in again.' 
      });
    }

    if (!decoded.sessionId || !decoded.userId) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Malformed session token.' 
      });
    }

    // Server-side session verification & revocation check
    const activeSession = await Session.findOne({
      sessionId: decoded.sessionId,
      userId: decoded.userId,
      revoked: false,
      expiresAt: { $gt: new Date() }
    });

    if (!activeSession) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Session has been revoked or expired. Please sign in again.' 
      });
    }

    // Load active user
    const user = await User.findById(decoded.userId).lean();
    if (!user) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'User account not found.' 
      });
    }

    req.user = user;
    req.session = activeSession;
    next();
  } catch (err) {
    console.error('Authentication middleware error:', err.message);
    return res.status(500).json({ message: 'Internal authentication error' });
  }
}

/**
 * Optional authentication: attaches req.user if valid session exists
 */
async function optionalAuth(req, res, next) {
  try {
    const rawToken = extractToken(req);
    if (!rawToken) return next();

    const secret = process.env.SESSION_SECRET || 'sdscc-secure-session-secret-dev-fallback-key';
    const decoded = jwt.verify(rawToken, secret);
    
    if (decoded && decoded.sessionId && decoded.userId) {
      const activeSession = await Session.findOne({
        sessionId: decoded.sessionId,
        userId: decoded.userId,
        revoked: false,
        expiresAt: { $gt: new Date() }
      });
      if (activeSession) {
        const user = await User.findById(decoded.userId).lean();
        if (user) {
          req.user = user;
          req.session = activeSession;
        }
      }
    }
  } catch (e) {
    // Ignore invalid optional auth
  }
  next();
}

module.exports = {
  requireAuth,
  optionalAuth,
  SESSION_COOKIE_NAME
};
