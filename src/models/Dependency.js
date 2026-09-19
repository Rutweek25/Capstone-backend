const mongoose = require('mongoose')

const DependencySchema = new mongoose.Schema({
  projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', index: true },
  name: { type: String, required: true, index: true },
  requestedVersion: { type: String },
  resolvedVersion: { type: String, index: true },
  type: { type: String },
  dependencySection: { type: String },
  parentNames: { type: [String], default: [] },
  parentVersions: { type: [String], default: [] },
  paths: { type: [[String]], default: [] },
  isOptional: { type: Boolean, default: false },
  isDevDependency: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
})

module.exports = mongoose.model('Dependency', DependencySchema)
