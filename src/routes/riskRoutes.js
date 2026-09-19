const express = require('express')
const router = express.Router()
const riskController = require('../controllers/riskController')

router.post('/projects/:id/risk/analyze', riskController.analyzeRisk)
router.get('/projects/:id/risk', riskController.getRiskResults)
router.get('/projects/:id/risk/summary', riskController.getRiskSummary)
router.get('/projects/:id/risk/dependency/:dependencyId', riskController.getRiskByDependency)

module.exports = router
