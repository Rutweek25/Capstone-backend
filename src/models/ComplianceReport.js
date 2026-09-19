const mongoose = require('mongoose')

const ComplianceReportSchema = new mongoose.Schema({
  projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', index: true, required: true },
  reportType: { type: String, default: 'FINAL_COMPLIANCE_REPORT' },
  reportVersion: { type: String, default: '1.0' },
  generatedAt: { type: Date, default: Date.now },
  overallStatus: { type: String, enum: ['COMPLIANT', 'REVIEW_REQUIRED', 'NON_COMPLIANT', 'ANALYSIS_INCOMPLETE'], required: true },
  riskScore: { type: Number, default: 0 },
  policyStatus: { type: mongoose.Schema.Types.Mixed },
  recommendationCount: {
    total: { type: Number, default: 0 },
    critical: { type: Number, default: 0 },
    high: { type: Number, default: 0 },
    medium: { type: Number, default: 0 },
    low: { type: Number, default: 0 },
    open: { type: Number, default: 0 }
  },
  filePath: { type: String },
  format: { type: String, default: 'JSON' },
  generationStatus: { type: String, default: 'COMPLETED' },
  summaryData: { type: mongoose.Schema.Types.Mixed }
})

module.exports = mongoose.model('ComplianceReport', ComplianceReportSchema)
