const mongoose = require('mongoose');
const Project = require('../models/Project');

/**
 * Middleware to authorize access to project-scoped endpoints.
 * Verifies that the requested project exists AND belongs to the authenticated user.
 * Returns 404 if not found or unauthorized, preventing cross-user project enumeration.
 */
async function authorizeProject(req, res, next) {
  try {
    const projectId = req.params.id || req.params.projectId;
    if (!projectId) {
      return res.status(400).json({ message: 'Project ID is required' });
    }

    if (!mongoose.Types.ObjectId.isValid(projectId)) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!req.user || !req.user._id) {
      return res.status(401).json({ message: 'Authentication required' });
    }

    const project = await Project.findOne({
      _id: projectId,
      ownerId: req.user._id
    });

    if (!project) {
      // Do not disclose whether the project exists under another user
      return res.status(404).json({ message: 'Project not found' });
    }

    req.project = project;
    next();
  } catch (err) {
    console.error('Project authorization error:', err.message);
    return res.status(500).json({ message: 'Internal authorization error' });
  }
}

module.exports = {
  authorizeProject
};
