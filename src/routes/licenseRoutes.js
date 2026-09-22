const express = require('express');
const router = express.Router();
const licenseController = require('../controllers/licenseController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

router.post('/projects/:id/licenses/analyze', requireAuth, authorizeProject, licenseController.analyzeLicenses);
router.get('/projects/:id/licenses', requireAuth, authorizeProject, licenseController.getLicenses);
router.get('/projects/:id/licenses/summary', requireAuth, authorizeProject, licenseController.getLicenseSummary);
router.get('/projects/:id/licenses/dependency/:dependencyId', requireAuth, authorizeProject, licenseController.getLicenseByDependency);
router.get('/projects/:id/licenses/:dependencyId', requireAuth, authorizeProject, licenseController.getLicenseByDependency);

module.exports = router;
