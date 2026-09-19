const express = require('express')
const router = express.Router()
const licenseController = require('../controllers/licenseController')

router.post('/projects/:id/licenses/analyze', licenseController.analyzeLicenses)
router.get('/projects/:id/licenses', licenseController.getLicenses)
router.get('/projects/:id/licenses/summary', licenseController.getLicenseSummary)
router.get('/projects/:id/licenses/dependency/:dependencyId', licenseController.getLicenseByDependency)
// Backwards-compatible route matching requested frontend path
router.get('/projects/:id/licenses/:dependencyId', licenseController.getLicenseByDependency)

module.exports = router
