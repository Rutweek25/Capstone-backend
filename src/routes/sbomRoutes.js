const express = require('express')
const router = express.Router()
const sbomController = require('../controllers/sbomController')

router.post('/:id/sbom/generate', sbomController.generateSBOM)
router.get('/:id/sbom', sbomController.getSBOM)
router.get('/:id/sbom/content', sbomController.getSBOMContent)
router.get('/:id/sbom/integrity', sbomController.verifySBOM)

module.exports = router
