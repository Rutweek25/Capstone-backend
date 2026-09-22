const express = require('express');
const router = express.Router();
const complianceReportController = require('../controllers/complianceReportController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

router.post('/projects/:id/reports/generate', requireAuth, authorizeProject, complianceReportController.generateReport);
router.get('/projects/:id/reports/:reportId/json', requireAuth, authorizeProject, complianceReportController.getReportJson);
router.get('/projects/:id/reports/:reportId', requireAuth, authorizeProject, complianceReportController.getReportById);
router.get('/projects/:id/reports', requireAuth, authorizeProject, complianceReportController.getReports);

module.exports = router;
