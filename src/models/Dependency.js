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
  // ---- SDSCC v2 (core engine) fields
  componentKey: { type: String, index: true },
  purl: { type: String },
  scope: { type: String, enum: ['prod', 'peer', 'optional', 'devOptional', 'dev', null], default: null },
  lockfileScope: { type: String },
  depth: { type: Number },
  pathCount: { type: String }, // BigInt as decimal string (can exceed 2^53)
  log10Paths: { type: Number },
  introducers: { type: [String], default: [] },
  inCycle: { type: Boolean, default: false },
  integrity: { type: String },
  resolved: { type: String },
  licenseRaw: { type: mongoose.Schema.Types.Mixed },
  licenseSource: { type: String },
  publisher: { type: String },
  locations: { type: [String], default: [] },
  hasInstallScript: { type: Boolean, default: false },
  unresolved: { type: Boolean, default: false },
  parentEdges: { type: [{ _id: false, from: String, spec: String, type: { type: String } }], default: [] },
  createdAt: { type: Date, default: Date.now }
})

module.exports = mongoose.model('Dependency', DependencySchema)
