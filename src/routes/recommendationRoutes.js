const express = require('express')
const router = express.Router()
const recommendationController = require('../controllers/recommendationController')

router.post('/projects/:id/recommendations/generate', recommendationController.generate)
router.get('/projects/:id/recommendations/summary', recommendationController.getSummary)
router.get('/projects/:id/recommendations/:recommendationId', recommendationController.getRecommendationById)
router.get('/projects/:id/recommendations', recommendationController.getRecommendations)
router.put('/projects/:id/recommendations/:recommendationId/status', recommendationController.updateStatus)

module.exports = router
