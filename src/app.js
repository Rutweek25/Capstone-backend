const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const connectDB = require('./config/db');
const projectRoutes = require('./routes/projectRoutes');
const dependencyRoutes = require('./routes/dependencyRoutes');
const sbomRoutes = require('./routes/sbomRoutes');
const vulnerabilityRoutes = require('./routes/vulnerabilityRoutes');
const licenseRoutes = require('./routes/licenseRoutes');
const riskRoutes = require('./routes/riskRoutes');
const policyRoutes = require('./routes/policyRoutes');
const recommendationRoutes = require('./routes/recommendationRoutes');
const complianceReportRoutes = require('./routes/complianceReportRoutes');

dotenv.config();

const app = express();
app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:5173' }));
app.use(express.json());

// Connect DB
connectDB();

// Routes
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
app.get('/api/health', (req, res) => res.json({ status: 'ok', database: connectDB.getDbStatus() }));
app.get('/api/system/status', (req, res) => res.json({ status: 'ok', database: connectDB.getDbStatus() }));

// Basic error handler
app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ message: err.message || 'Internal server error' });
});

module.exports = app;
