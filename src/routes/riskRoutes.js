const express = require('express');
const router = express.Router();
const riskController = require('../controllers/riskController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

router.post('/projects/:id/risk/analyze', requireAuth, authorizeProject, riskController.analyzeRisk);
router.get('/projects/:id/risk', requireAuth, authorizeProject, riskController.getRiskResults);
router.get('/projects/:id/risk/summary', requireAuth, authorizeProject, riskController.getRiskSummary);
router.get('/projects/:id/risk/dependency/:dependencyId', requireAuth, authorizeProject, riskController.getRiskByDependency);

module.exports = router;
