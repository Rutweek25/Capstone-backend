const mongoose = require('mongoose')
const Project = require('../models/Project')
const License = require('../models/License')
const { analyze } = require('../services/licenseAnalyzer')

exports.analyzeLicenses = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json({ success: true, summary: { totalDependencies: 0, detected: 0, unknown: 0, approved: 0, review: 0 } })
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

exports.getLicenses = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json({ projectId: req.params.id, licenses: [] })
    }
    const rows = await License.find({ projectId: req.params.id }).lean()
    res.json({ projectId: req.params.id, licenses: rows })
  } catch (err) {
    res.json({ projectId: req.params.id, licenses: [] })
  }
}

exports.getLicenseSummary = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json({ projectId: req.params.id, summary: { totalDependencies: 0, detected: 0, unknown: 0, approved: 0, review: 0 } })
    }
    const project = await Project.findById(req.params.id).lean()
    if (!project) return res.status(404).json({ message: 'Project not found' })
    const summary = {
      totalDependencies: project.totalDependencies || 0,
      detected: project.totalLicensedDependencies || 0,
      unknown: project.unknownLicenses || 0,
      approved: project.approvedLicenses || 0,
      review: project.reviewLicenses || 0
    }
    res.json({ projectId: req.params.id, summary })
  } catch (err) {
    res.json({ projectId: req.params.id, summary: { totalDependencies: 0, detected: 0, unknown: 0, approved: 0, review: 0 } })
  }
}

exports.getLicenseByDependency = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(404).json({ message: 'License not found' })
    }
    const lic = await License.findOne({ dependencyId: req.params.dependencyId }).lean()
    if (!lic) return res.status(404).json({ message: 'License not found' })
    res.json({ license: lic })
  } catch (err) { next(err) }
}
