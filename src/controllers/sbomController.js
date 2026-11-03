const fs = require('fs')
const mongoose = require('mongoose')
const Project = require('../models/Project')
const SBOM = require('../models/SBOM')
const { generateAndStore, verifyStored } = require('../services/sbomGenerator')
const inMemoryStore = require('../utils/inMemoryStore')

const UNAVAILABLE = { message: 'Database unavailable: SBOM cannot be generated or verified (fail-closed).' }

exports.generateSBOM = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) return res.status(503).json(UNAVAILABLE) // v1 returned a fabricated quality 100 / VERIFIED SBOM
    const projectId = req.params.id
    const project = await Project.findById(projectId)
    if (!project) return res.status(404).json({ message: 'Project not found' })
    if (project.dependencyAnalysisStatus !== 'COMPLETED') return res.status(400).json({ message: 'Dependency analysis must be completed before SBOM generation.' })
    let out
    try { out = await generateAndStore(projectId) } catch (err) { return res.status(500).json({ message: 'SBOM generation failed', detail: err.message }) }
    const d = out.sbomDoc
    res.json({ success: true, sbom: { projectId, format: d.format, specVersion: d.specVersion, componentCount: d.componentCount, qualityScore: d.qualityScore, ntiaScore: d.ntiaScore, schemaValid: d.schemaValid, integrityStatus: d.integrityStatus, signatureAlgorithm: d.signatureAlgorithm, quality: out.quality } })
  } catch (err) { next(err) }
}

exports.getSBOM = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState === 1) {
      const sbom = await SBOM.findOne({ projectId: req.params.id }).sort({ generatedAt: -1 }).lean()
      if (sbom) return res.json({ sbom })
    }
    const memSbom = inMemoryStore.sboms.get(req.params.id)
    if (memSbom) { const { bom, ...meta } = memSbom; return res.json({ sbom: meta }) }
    res.status(404).json({ message: 'SBOM not found' })
  } catch (err) { next(err) }
}

exports.getSBOMContent = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState === 1) {
      const sbom = await SBOM.findOne({ projectId: req.params.id }).lean()
      if (sbom && sbom.filePath && fs.existsSync(sbom.filePath)) return res.type('application/vnd.cyclonedx+json').send(fs.readFileSync(sbom.filePath, 'utf8'))
    }
    const memSbom = inMemoryStore.sboms.get(req.params.id)
    if (memSbom && memSbom.bom) return res.type('application/vnd.cyclonedx+json').send(JSON.stringify(memSbom.bom, null, 2))
    res.status(404).json({ message: 'SBOM not found' })
  } catch (err) { next(err) }
}

exports.verifySBOM = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) return res.status(503).json(UNAVAILABLE) // v1 answered VERIFIED with "MOCK-HASH"
    const result = await verifyStored(req.params.id)
    if (result.status === 'MISSING') return res.status(404).json({ message: 'SBOM not found' })
    await SBOM.updateOne({ projectId: req.params.id }, { $set: { integrityStatus: result.status } })
    await Project.updateOne({ _id: req.params.id }, { $set: { sbomIntegrityStatus: result.status } })
    res.json(result)
  } catch (err) { next(err) }
}
