const mongoose = require('mongoose')

const LicenseSchema = new mongoose.Schema({
  projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', index: true },
  dependencyId: { type: mongoose.Schema.Types.ObjectId, ref: 'Dependency' },
  packageName: { type: String, index: true },
  packageVersion: { type: String },
  detectedLicense: { type: mongoose.Schema.Types.Mixed },
  normalizedLicense: { type: mongoose.Schema.Types.Mixed },
  spdxIdentifier: { type: mongoose.Schema.Types.Mixed },
  licenseSource: { type: String },
  detectionStatus: { type: String, enum: ['DETECTED','UNKNOWN','CONFLICTING'], default: 'UNKNOWN' },
  complianceStatus: { type: String, enum: ['APPROVED','REVIEW','UNKNOWN'], default: 'UNKNOWN' },
  licenseText: { type: String },
  retrievedAt: { type: Date, default: Date.now }
})

module.exports = mongoose.model('License', LicenseSchema)
