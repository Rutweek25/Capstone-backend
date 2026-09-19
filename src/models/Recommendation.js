const mongoose = require('mongoose')

const RecommendationSchema = new mongoose.Schema({
  projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', index: true, required: true },
  dependencyId: { type: mongoose.Schema.Types.ObjectId, ref: 'Dependency' },
  vulnerabilityId: { type: mongoose.Schema.Types.ObjectId, ref: 'Vulnerability' },
  category: { type: String, enum: ['SECURITY', 'LICENSE', 'SBOM', 'POLICY', 'DEPENDENCY'], required: true },
  priority: { type: String, enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'], required: true },
  title: { type: String, required: true },
  description: { type: String },
  reason: { type: String },
  packageName: { type: String },
  currentVersion: { type: String },
  recommendedVersion: { type: String },
  action: { type: String },
  riskScore: { type: Number },
  riskLevel: { type: String },
  status: { type: String, enum: ['OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'DISMISSED'], default: 'OPEN' },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
})

module.exports = mongoose.model('Recommendation', RecommendationSchema)
