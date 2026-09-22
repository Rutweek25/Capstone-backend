const express = require('express');
const router = express.Router();
const recommendationController = require('../controllers/recommendationController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

router.post('/projects/:id/recommendations/generate', requireAuth, authorizeProject, recommendationController.generate);
router.get('/projects/:id/recommendations/summary', requireAuth, authorizeProject, recommendationController.getSummary);
router.get('/projects/:id/recommendations/:recommendationId', requireAuth, authorizeProject, recommendationController.getRecommendationById);
router.get('/projects/:id/recommendations', requireAuth, authorizeProject, recommendationController.getRecommendations);
router.put('/projects/:id/recommendations/:recommendationId/status', requireAuth, authorizeProject, recommendationController.updateStatus);

module.exports = router;
