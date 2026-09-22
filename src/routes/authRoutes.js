const express = require('express');
const router = express.Router();
const rateLimit = require('express-rate-limit');
const authController = require('../controllers/authController');
const { requireAuth, optionalAuth } = require('../middleware/authMiddleware');

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 auth requests per windowMs
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many authentication attempts. Please try again later.' }
});

// Public auth endpoints
router.get('/config', authController.getAuthConfig);
router.post('/google', authLimiter, authController.googleAuth);
router.post('/dev-login', authLimiter, authController.devLogin);

// Session inspection & termination
router.get('/me', optionalAuth, authController.getMe);
router.post('/logout', optionalAuth, authController.logout);

module.exports = router;
