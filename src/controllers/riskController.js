const mongoose = require('mongoose')
const RiskAnalysis = require('../models/RiskAnalysis')
const { analyze } = require('../services/riskAnalyzer')
const Project = require('../models/Project')

exports.analyzeRisk = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json({ success: true, summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0, averageRiskScore: 0 } })
    }
    const projectId = req.params.id
    const project = await Project.findById(projectId)
    if (!project) return res.status(404).json({ message: 'Project not found' })

    project.riskAnalysisStatus = 'SCANNING'
    project.riskAnalysisStartedAt = new Date()
    await project.save()

    try {
      const result = await analyze(projectId)
      return res.json({ success: true, summary: result.summary })
    } catch (err) {
      project.riskAnalysisStatus = 'FAILED'
      project.riskAnalysisError = err.message
      await project.save()
      return res.status(500).json({ message: 'Risk analysis failed', detail: err.message })
    }
  } catch (err) { next(err) }
}

exports.getRiskResults = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json({ projectId: req.params.id, risks: [] })
    }
    const rows = await RiskAnalysis.find({ projectId: req.params.id }).lean()
    res.json({ projectId: req.params.id, risks: rows })
  } catch (err) {
    res.json({ projectId: req.params.id, risks: [] })
  }
}

exports.getRiskSummary = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json({ projectId: req.params.id, summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0, averageRiskScore: 0 } })
    }
    const project = await Project.findById(req.params.id).lean()
    if (!project) return res.status(404).json({ message: 'Project not found' })
    const summary = {
      total: (project.criticalRiskCount||0)+(project.highRiskCount||0)+(project.mediumRiskCount||0)+(project.lowRiskCount||0)+(project.unknownRiskCount||0),
      critical: project.criticalRiskCount || 0,
      high: project.highRiskCount || 0,
      medium: project.mediumRiskCount || 0,
      low: project.lowRiskCount || 0,
      unknown: project.unknownRiskCount || 0,
      averageRiskScore: project.averageRiskScore || 0
    }
    res.json({ projectId: req.params.id, summary })
  } catch (err) {
    res.json({ projectId: req.params.id, summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0, averageRiskScore: 0 } })
  }
}

exports.getRiskByDependency = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(404).json({ message: 'Risk not found' })
    }
    const row = await RiskAnalysis.findOne({ dependencyId: req.params.dependencyId }).lean()
    if (!row) return res.status(404).json({ message: 'Risk not found' })
    res.json({ risk: row })
  } catch (err) { next(err) }
}
