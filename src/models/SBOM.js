const mongoose = require('mongoose')

const SBOMSchema = new mongoose.Schema({
  projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', index: true },
  filePath: { type: String, required: true },
  format: { type: String, default: 'CycloneDX JSON' },
  specVersion: { type: String },
  serialNumber: { type: String },
  componentCount: { type: Number },
  generatedAt: { type: Date, default: Date.now },
  qualityScore: { type: Number },
  integrityHash: { type: String },
  integrityStatus: { type: String },
  generationStatus: { type: String, default: 'COMPLETED' },
  generationError: { type: String }
})

module.exports = mongoose.model('SBOM', SBOMSchema)
