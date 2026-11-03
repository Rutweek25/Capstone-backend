const mongoose = require('mongoose')

const PolicySchema = new mongoose.Schema({
  name: { type: String, required: true },
  ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', index: true },
  category: { type: String, enum: ['SECURITY','LICENSE','SBOM','COMPLIANCE'], required: true },
  enabled: { type: Boolean, default: true },
  rules: { type: mongoose.Schema.Types.Mixed },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
})

module.exports = mongoose.model('Policy', PolicySchema)
