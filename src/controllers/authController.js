const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const User = require('../models/User');
const Session = require('../models/Session');
const { SESSION_COOKIE_NAME } = require('../middleware/authMiddleware');

const SESSION_EXPIRY_DAYS = 7;
const SESSION_EXPIRY_MS = SESSION_EXPIRY_DAYS * 24 * 60 * 60 * 1000;

function getCookieOptions() {
  const isProd = process.env.NODE_ENV === 'production';
  return {
    httpOnly: true,
    secure: isProd,
    sameSite: isProd ? 'strict' : 'lax',
    maxAge: SESSION_EXPIRY_MS,
    path: '/'
  };
}

/**
 * Creates a server-side session, signs a session token, and sets the HttpOnly cookie.
 */
async function createSessionAndSetCookie(res, user, req) {
  const sessionId = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + SESSION_EXPIRY_MS);

  const ipAddress = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
  const userAgent = req.headers['user-agent'] || '';

  await Session.create({
    sessionId,
    userId: user._id,
    ipAddress: typeof ipAddress === 'string' ? ipAddress : '',
    userAgent,
    expiresAt,
    revoked: false
  });

  const secret = process.env.SESSION_SECRET || 'sdscc-secure-session-secret-dev-fallback-key';
  const token = jwt.sign(
    { 
      sessionId, 
      userId: user._id 
    }, 
    secret, 
    { expiresIn: `${SESSION_EXPIRY_DAYS}d` }
  );

  res.cookie(SESSION_COOKIE_NAME, token, getCookieOptions());
  return token;
}

/**
 * POST /api/auth/google
 * Validates Google ID token via official Google Identity Services library.
 * Creates new user if sub does not exist, or updates existing user.
 * Issues revocable server session and HttpOnly cookie.
 */
exports.googleAuth = async (req, res) => {
  try {
    const { credential } = req.body;
    if (!credential) {
      return res.status(400).json({ 
        authenticated: false, 
        message: 'Google identity token (credential) is required.' 
      });
    }

    const clientId = process.env.GOOGLE_CLIENT_ID;
    if (!clientId) {
      // Missing GOOGLE_CLIENT_ID must NOT automatically enable dev bypass.
      return res.status(500).json({
        authenticated: false,
        message: 'Google Authentication is not configured on the server. GOOGLE_CLIENT_ID environment variable is missing.'
      });
    }

    const client = new OAuth2Client(clientId);
    let ticket;
    try {
      ticket = await client.verifyIdToken({
        idToken: credential,
        audience: clientId
      });
    } catch (err) {
      console.warn('Google token verification failed:', err.message);
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Google identity token verification failed. The token may be invalid or expired.' 
      });
    }

    const payload = ticket.getPayload();
    if (!payload) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Unable to extract claims from Google token.' 
      });
    }

    // Cryptographic claim verifications:
    // 1. Google subject identifier (sub)
    const googleId = payload.sub;
    if (!googleId) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Google token does not contain a valid subject (sub) claim.' 
      });
    }

    // 2. Issuer check
    const validIssuers = ['accounts.google.com', 'https://accounts.google.com'];
    if (!validIssuers.includes(payload.iss)) {
      return res.status(401).json({ 
        authenticated: false, 
        message: 'Invalid token issuer.' 
      });
    }

    // 3. Email & verification status
    const email = (payload.email || '').toLowerCase().trim();
    const name = payload.name || payload.given_name || email.split('@')[0] || 'Google User';
    const profileImage = payload.picture || '';

    // STRICT IDENTITY RULE: Use Google `sub` as the immutable provider key.
    // Never automatically merge accounts solely because email addresses match.
    let user = await User.findOne({ googleId });

    if (!user) {
      // New user registration
      user = await User.create({
        googleId,
        name,
        email,
        profileImage,
        authProvider: 'google',
        role: 'user',
        lastLoginAt: new Date()
      });
    } else {
      // Existing user sign-in: update profile details and lastLoginAt
      user.name = name;
      if (profileImage) user.profileImage = profileImage;
      user.lastLoginAt = new Date();
      await user.save();
    }

    // Issue server-managed session & HttpOnly cookie
    await createSessionAndSetCookie(res, user, req);

    return res.json({
      authenticated: true,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        profileImage: user.profileImage,
        role: user.role
      }
    });
  } catch (err) {
    console.error('Google authentication error:', err.message);
    return res.status(500).json({ 
      authenticated: false, 
      message: 'Authentication failed due to an internal server error.' 
    });
  }
};

/**
 * GET /api/auth/me
 * Returns currently authenticated user if session is valid and active.
 */
exports.getMe = async (req, res) => {
  if (!req.user) {
    return res.json({ authenticated: false });
  }

  return res.json({
    authenticated: true,
    user: {
      id: req.user._id,
      name: req.user.name,
      email: req.user.email,
      profileImage: req.user.profileImage || '',
      role: req.user.role || 'user'
    }
  });
};

/**
 * POST /api/auth/logout
 * Explicitly revokes server-side session and clears client cookie.
 */
exports.logout = async (req, res) => {
  try {
    if (req.session && req.session.sessionId) {
      await Session.updateOne(
        { sessionId: req.session.sessionId },
        { $set: { revoked: true } }
      );
    }

    const clearOptions = { ...getCookieOptions(), maxAge: 0 };
    res.clearCookie(SESSION_COOKIE_NAME, clearOptions);

    return res.json({
      authenticated: false,
      message: 'Logged out successfully.'
    });
  } catch (err) {
    console.error('Logout error:', err.message);
    return res.status(500).json({ message: 'Error terminating session.' });
  }
};

/**
 * POST /api/auth/dev-login
 * Development & Demo-only bypass.
 * STRICTLY DISABLED in production and whenever DEMO_MODE !== 'true'.
 */
exports.devLogin = async (req, res) => {
  const isDemoMode = process.env.DEMO_MODE === 'true';
  const isProd = process.env.NODE_ENV === 'production';

  if (!isDemoMode || isProd) {
    return res.status(403).json({
      authenticated: false,
      message: 'Developer login is strictly disabled. It is only permitted when DEMO_MODE=true in non-production environments.'
    });
  }

  try {
    let demoUser = await User.findOne({ googleId: 'demo-system-seed-user' });
    if (!demoUser) {
      demoUser = await User.create({
        googleId: 'demo-system-seed-user',
        name: 'SDSCC Demo Account',
        email: 'demo@sdscc.internal',
        profileImage: '',
        authProvider: 'system',
        role: 'user',
        lastLoginAt: new Date()
      });
    } else {
      demoUser.lastLoginAt = new Date();
      await demoUser.save();
    }

    await createSessionAndSetCookie(res, demoUser, req);

    return res.json({
      authenticated: true,
      user: {
        id: demoUser._id,
        name: demoUser.name,
        email: demoUser.email,
        profileImage: demoUser.profileImage,
        role: demoUser.role,
        isDemoAccount: true
      }
    });
  } catch (err) {
    console.error('Dev login error:', err.message);
    return res.status(500).json({ message: 'Internal error in demo login.' });
  }
};

/**
 * GET /api/auth/config
 * Exposes safe public auth parameters (googleClientId, demoMode).
 */
exports.getAuthConfig = (req, res) => {
  return res.json({
    googleClientId: process.env.GOOGLE_CLIENT_ID || '',
    demoMode: process.env.DEMO_MODE === 'true' && process.env.NODE_ENV !== 'production'
  });
};

