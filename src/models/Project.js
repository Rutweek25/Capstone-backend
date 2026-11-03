const mongoose = require('mongoose');

const ProjectSchema = new mongoose.Schema({
  name: { type: String, required: true },
  ownerId: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: function() {
      // Required in production, optional only during migration/initialization
      return process.env.ALLOW_ANONYMOUS_PROJECTS !== 'true' && process.env.NODE_ENV === 'production';
    },
    index: true 
  },
  originalFileName: { type: String },
  ecosystem: { type: String, default: 'npm' },
  packageManager: { type: String },
  projectName: { type: String },
  projectVersion: { type: String },
  projectLicense: { type: mongoose.Schema.Types.Mixed },
  lockfileVersion: { type: Number },
  vulnerabilityAnalysisStatus: { type: String },
  vulnerabilityAnalysisCompletedAt: { type: Date },
  vulnerabilityAnalysisError: { type: String },
  totalVulnerabilities: { type: Number, default: 0 },
  criticalVulnerabilities: { type: Number, default: 0 },
  highVulnerabilities: { type: Number, default: 0 },
  mediumVulnerabilities: { type: Number, default: 0 },
  lowVulnerabilities: { type: Number, default: 0 },
  rejectedLicenses: { type: Number, default: 0 },
  projectRiskIndex: { type: Number },
  riskMass: { type: Number },
  sbomNtiaScore: { type: Number },
  policyVerdict: { type: String },
  complianceStatus: { type: String },
  packageJsonPath: { type: String },
  packageLockPath: { type: String },
  dependencyCounts: {
    dependencies: { type: Number, default: 0 },
    devDependencies: { type: Number, default: 0 },
    peerDependencies: { type: Number, default: 0 },
    optionalDependencies: { type: Number, default: 0 }
  },
  dependencyAnalysisStatus: { type: String },
  dependencyAnalysisStartedAt: { type: Date },
  dependencyAnalysisCompletedAt: { type: Date },
  dependencyAnalysisError: { type: String },
  totalDependencies: { type: Number, default: 0 },
  directDependencies: { type: Number, default: 0 },
  transitiveDependencies: { type: Number, default: 0 },
  status: { type: String, default: 'uploaded' },
  analysisStatus: { type: String, default: 'pending' },
  analysisError: { type: String },
  analyzedAt: { type: Date },
  sbomStatus: { type: String },
  sbomGeneratedAt: { type: Date },
  sbomQualityScore: { type: Number },
  sbomIntegrityStatus: { type: String },
  sbomId: { type: mongoose.Schema.Types.ObjectId, ref: 'SBOM' },
  uploadPath: { type: String },
  // License analysis fields
  licenseAnalysisStatus: { type: String },
  licenseAnalysisCompletedAt: { type: Date },
  totalLicensedDependencies: { type: Number, default: 0 },
  approvedLicenses: { type: Number, default: 0 },
  reviewLicenses: { type: Number, default: 0 },
  unknownLicenses: { type: Number, default: 0 },
  // Phase 7: Risk analysis fields
  riskAnalysisStatus: { type: String },
  riskAnalysisStartedAt: { type: Date },
  riskAnalysisCompletedAt: { type: Date },
  riskAnalysisError: { type: String },
  criticalRiskCount: { type: Number, default: 0 },
  highRiskCount: { type: Number, default: 0 },
  mediumRiskCount: { type: Number, default: 0 },
  lowRiskCount: { type: Number, default: 0 },
  unknownRiskCount: { type: Number, default: 0 },
  averageRiskScore: { type: Number },
  sourceType: { 
    type: String, 
    enum: ['upload', 'github'], 
    default: 'upload',
    index: true
  },
  github: {
    repositoryUrl: { type: String },
    owner: { type: String },
    name: { type: String },
    branch: { type: String },
    commitSha: { type: String },
    defaultBranch: { type: String },
    fetchedAt: { type: Date }
  },
  createdAt: { type: Date, default: Date.now }
});

ProjectSchema.index({ ownerId: 1, createdAt: -1 });
ProjectSchema.index({ ownerId: 1, 'github.repositoryUrl': 1, 'github.commitSha': 1 });

module.exports = mongoose.model('Project', ProjectSchema);
