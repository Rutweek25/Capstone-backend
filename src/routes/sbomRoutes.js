const express = require('express');
const router = express.Router();
const sbomController = require('../controllers/sbomController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

router.post('/:id/sbom/generate', requireAuth, authorizeProject, sbomController.generateSBOM);
router.get('/:id/sbom', requireAuth, authorizeProject, sbomController.getSBOM);
router.get('/:id/sbom/content', requireAuth, authorizeProject, sbomController.getSBOMContent);
router.get('/:id/sbom/integrity', requireAuth, authorizeProject, sbomController.verifySBOM);

module.exports = router;
