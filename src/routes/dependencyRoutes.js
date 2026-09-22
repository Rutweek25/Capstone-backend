const express = require('express');
const router = express.Router();
const dependencyController = require('../controllers/dependencyController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

// All dependency endpoints operate on project :id
router.post('/:id/dependencies/analyze', requireAuth, authorizeProject, dependencyController.analyzeDependencies);
router.get('/:id/dependencies', requireAuth, authorizeProject, dependencyController.getDependencies);
router.get('/:id/graph', requireAuth, authorizeProject, dependencyController.getDependencyGraphData);

module.exports = router;
