const express = require('express')
const router = express.Router()
const complianceReportController = require('../controllers/complianceReportController')

router.post('/projects/:id/reports/generate', complianceReportController.generateReport)
router.get('/projects/:id/reports/:reportId/json', complianceReportController.getReportJson)
router.get('/projects/:id/reports/:reportId', complianceReportController.getReportById)
router.get('/projects/:id/reports', complianceReportController.getReports)

module.exports = router
