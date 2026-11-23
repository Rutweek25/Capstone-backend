const dotenv = require('dotenv');
dotenv.config();

const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const connectDB = require('./config/db');

const authRoutes = require('./routes/authRoutes');
const projectRoutes = require('./routes/projectRoutes');
const dependencyRoutes = require('./routes/dependencyRoutes');
const sbomRoutes = require('./routes/sbomRoutes');
const vulnerabilityRoutes = require('./routes/vulnerabilityRoutes');
const licenseRoutes = require('./routes/licenseRoutes');
const riskRoutes = require('./routes/riskRoutes');
const policyRoutes = require('./routes/policyRoutes');
const recommendationRoutes = require('./routes/recommendationRoutes');
const complianceReportRoutes = require('./routes/complianceReportRoutes');

const app = express();

const allowedOrigin = process.env.CLIENT_URL || 'http://localhost:5173';
app.use(cors({
  origin: allowedOrigin,
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
}));

app.use(express.json());
app.use(cookieParser());

// Security headers: Support Google Identity Services popup auth flow cleanly
app.use((req, res, next) => {
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  next();
});

// Connect DB (Tests manage their own in-memory database)
if (process.env.NODE_ENV !== 'test') {
  connectDB().catch((err) => {
    console.error('[DB] Critical database initialization failure:', err.message);
  });
}

// Authentication Routes (Public + Session inspection)
app.use('/api/auth', authRoutes);

// Protected Project Subsystems
app.use('/api/projects', projectRoutes);
app.use('/api/projects', dependencyRoutes);
app.use('/api/projects', sbomRoutes);
app.use('/api/projects', vulnerabilityRoutes);
app.use('/api', licenseRoutes);
app.use('/api', riskRoutes);
app.use('/api', policyRoutes);
app.use('/api', recommendationRoutes);
app.use('/api', complianceReportRoutes);

// Health & System Status
app.get('/api/health', (req, res) => res.json({
  status: 'ok',
  database: connectDB.getDbStatus(),
  demoMode: process.env.DEMO_MODE === 'true'
}));
app.get('/api/system/status', (req, res) => res.json({
  status: 'ok',
  database: connectDB.getDbStatus(),
  demoMode: process.env.DEMO_MODE === 'true'
}));

// Basic error handler
app.use((err, req, res, next) => {
  const uploadError = require('./middleware/uploadMiddleware').uploadErrorResponse(err);
  if (uploadError) return res.status(uploadError.status).json(uploadError.body);
  console.error('Unhandled server error:', err.message);
  res.status(err.status || 500).json({ message: err.message || 'Internal server error' });
});

module.exports = app;
