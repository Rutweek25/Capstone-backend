const express = require('express');
const router = express.Router();
const policyController = require('../controllers/policyController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

// Project-specific policy evaluation & results
router.post('/projects/:id/policies/evaluate', requireAuth, authorizeProject, policyController.evaluatePolicies);
router.get('/projects/:id/policies/results', requireAuth, authorizeProject, policyController.getPolicyResults);
router.get('/projects/:id/policies', requireAuth, authorizeProject, policyController.getPolicies);

// Policy definitions (requires authentication)
router.post('/policies', requireAuth, policyController.createPolicy);
router.put('/policies/:id', requireAuth, policyController.updatePolicy);
router.delete('/policies/:id', requireAuth, policyController.deletePolicy);

module.exports = router;
