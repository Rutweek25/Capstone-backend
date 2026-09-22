const express = require('express');
const router = express.Router();
const multer = require('../middleware/uploadMiddleware');
const projectController = require('../controllers/projectController');
const { requireAuth } = require('../middleware/authMiddleware');
const { authorizeProject } = require('../middleware/projectAuthMiddleware');

const rateLimit = require('express-rate-limit');
const githubController = require('../controllers/githubController');

const githubLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many repository analysis requests. Please try again later.' }
});

// User-scoped project endpoints
router.get('/', requireAuth, projectController.listProjects);
router.post('/upload', requireAuth, multer.single('file'), projectController.uploadProject);
router.post('/from-github', requireAuth, githubLimiter, githubController.createProjectFromGithub);
router.post('/github/validate', requireAuth, githubLimiter, githubController.validateGithubRepo);
router.get('/:id', requireAuth, authorizeProject, projectController.getProject);
router.post('/:id/analyze', requireAuth, authorizeProject, projectController.analyzeProject);
router.delete('/:id', requireAuth, authorizeProject, projectController.deleteProject);

module.exports = router;
