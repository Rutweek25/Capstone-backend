const mongoose = require('mongoose')
const Project = require('../models/Project')
const License = require('../models/License')
const { analyze } = require('../services/licenseAnalyzer')

exports.analyzeLicenses = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(503).json({ message: 'Database unavailable: analysis results cannot be computed or persisted (fail-closed).' })
    }
    const projectId = req.params.id
    const project = await Project.findById(projectId)
    if (!project) return res.status(404).json({ message: 'Project not found' })
    if (project.dependencyAnalysisStatus !== 'COMPLETED') return res.status(400).json({ message: 'Dependency analysis must be completed before license analysis.' })

    project.licenseAnalysisStatus = 'SCANNING'
    project.licenseAnalysisStartedAt = new Date()
    await project.save()

    try {
      const result = await analyze(projectId)
      res.json({ success: true, summary: result.summary })
    } catch (err) {
      project.licenseAnalysisStatus = 'FAILED'
      project.licenseAnalysisError = err.message
      await project.save()
      return res.status(500).json({ message: 'License analysis failed', detail: err.message })
    }
  } catch (err) { next(err) }
}

const inMemoryStore = require('../utils/inMemoryStore')

exports.getLicenses = async (req, res, next) => {
  try {
    let rows = []
    if (mongoose.connection.readyState === 1) {
      rows = await License.find({ projectId: req.params.id }).lean()
    } else {
      rows = inMemoryStore.licenses.get(req.params.id) || []
    }
    res.json({ projectId: req.params.id, licenses: rows })
  } catch (err) {
    const rows = inMemoryStore.licenses.get(req.params.id) || []
    res.json({ projectId: req.params.id, licenses: rows })
  }
}

exports.getLicenseSummary = async (req, res, next) => {
  try {
    let summary = { totalDependencies: 0, detected: 0, unknown: 0, approved: 0, review: 0, rejected: 0 }
    if (mongoose.connection.readyState === 1) {
      const rows = await License.find({ projectId: req.params.id }).lean()
      summary.totalDependencies = rows.length
      for (const r of rows) {
        if (r.detectionStatus === 'DETECTED') summary.detected++
        else summary.unknown++
        if (r.complianceStatus === 'APPROVED') summary.approved++
        else if (r.complianceStatus === 'REVIEW') summary.review++
        else if (r.complianceStatus === 'REJECTED') summary.rejected++
      }
    } else {
      const project = inMemoryStore.projects.get(req.params.id)
      const rows = inMemoryStore.licenses.get(req.params.id) || []
      summary = {
        totalDependencies: project?.totalDependencies ?? rows.length,
        detected: project?.totalLicensedDependencies ?? rows.filter(r => r.complianceStatus !== 'UNKNOWN').length,
        unknown: project?.unknownLicenses ?? rows.filter(r => r.complianceStatus === 'UNKNOWN').length,
        approved: project?.approvedLicenses ?? rows.filter(r => r.complianceStatus === 'APPROVED').length,
        review: project?.reviewLicenses ?? rows.filter(r => r.complianceStatus === 'REVIEW').length,
        rejected: project?.rejectedLicenses ?? rows.filter(r => r.complianceStatus === 'REJECTED').length
      }
    }
    res.json({ projectId: req.params.id, summary })
  } catch (err) {
    res.json({ projectId: req.params.id, summary: { totalDependencies: 0, detected: 0, unknown: 0, approved: 0, review: 0, rejected: 0 } })
  }
}

exports.getLicenseByDependency = async (req, res, next) => {
  try {
    const projectId = req.params.id
    const depId = req.params.dependencyId
    if (mongoose.connection.readyState !== 1) {
      const rows = inMemoryStore.licenses.get(projectId) || []
      const lic = rows.find(r => r.dependencyId === depId || r._id === depId)
      if (lic) return res.json({ license: lic })
      return res.status(404).json({ message: 'License not found' })
    }
    const query = { projectId, $or: [{ dependencyId: depId }] }
    if (mongoose.Types.ObjectId.isValid(depId)) {
      query.$or.push({ _id: depId })
    }
    const lic = await License.findOne(query).lean()
    if (!lic) return res.status(404).json({ message: 'License not found' })
    res.json({ license: lic })
  } catch (err) { next(err) }
}
