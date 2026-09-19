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
  calculatedAt: { type: Date, default: Date.now }
})

module.exports = mongoose.model('RiskAnalysis', RiskAnalysisSchema)
