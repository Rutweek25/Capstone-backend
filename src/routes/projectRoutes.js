const express = require('express');
const router = express.Router();
const multer = require('../middleware/uploadMiddleware');
const projectController = require('../controllers/projectController');

router.post('/upload', multer.single('file'), projectController.uploadProject);
router.post('/:id/analyze', projectController.analyzeProject);
router.get('/', projectController.listProjects);
router.get('/:id', projectController.getProject);

module.exports = router;
