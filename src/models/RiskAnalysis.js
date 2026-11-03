const mongoose = require('mongoose')

const RiskAnalysisSchema = new mongoose.Schema({
  projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', index: true },
  dependencyId: { type: mongoose.Schema.Types.ObjectId, ref: 'Dependency' },
  vulnerabilityId: { type: mongoose.Schema.Types.ObjectId, ref: 'Vulnerability' },
  packageName: { type: String, index: true },
  packageVersion: { type: String },
  vulnerabilitySeverity: { type: String },
  cvssScore: { type: Number },
  dependencyType: { type: String },
  dependencyPaths: { type: [[String]], default: [] },
  fixAvailable: { type: Boolean },
  licenseStatus: { type: String },
  riskScore: { type: Number },
  riskLevel: { type: String },
  priority: { type: Number },
  reasons: { type: [String], default: [] },
  // ---- SDSCC v2 (CSR-2.0) fields
  modelVersion: { type: String },
  scope: { type: String },
  depth: { type: Number },
  pathCount: { type: String },
  exposure: { type: Number },
  cvssBand: { type: String },
  remediationPriority: { type: Number },
  fixability: { type: String },
  safeVersion: { type: String },
  upgradeType: { type: String },
  breaking: { type: Boolean },
  introducers: { type: [String], default: [] },
  severityImputed: { type: Boolean, default: false },
  malicious: { type: Boolean, default: false },
  calculatedAt: { type: Date, default: Date.now }
})

module.exports = mongoose.model('RiskAnalysis', RiskAnalysisSchema)
