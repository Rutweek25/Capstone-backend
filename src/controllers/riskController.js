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

const inMemoryStore = require('../utils/inMemoryStore')

exports.getRiskResults = async (req, res, next) => {
  try {
    let rows = []
    if (mongoose.connection.readyState === 1) {
      rows = await RiskAnalysis.find({ projectId: req.params.id }).lean()
    } else {
      rows = inMemoryStore.risks.get(req.params.id) || []
    }
    res.json({ projectId: req.params.id, risks: rows })
  } catch (err) {
    const rows = inMemoryStore.risks.get(req.params.id) || []
    res.json({ projectId: req.params.id, risks: rows })
  }
}

exports.getRiskSummary = async (req, res, next) => {
  try {
    let summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0, averageRiskScore: 0 }
    if (mongoose.connection.readyState === 1) {
      const rows = await RiskAnalysis.find({ projectId: req.params.id }).lean()
      summary.total = rows.length
      let totalScore = 0
      for (const r of rows) {
        const lvl = (r.riskLevel || 'UNKNOWN').toUpperCase()
        if (lvl === 'CRITICAL') summary.critical++
        else if (lvl === 'HIGH') summary.high++
        else if (lvl === 'MEDIUM') summary.medium++
        else if (lvl === 'LOW') summary.low++
        else summary.unknown++
        totalScore += r.riskScore || 0
      }
      summary.averageRiskScore = rows.length ? Math.round(totalScore / rows.length) : 0
    } else {
      const project = inMemoryStore.projects.get(req.params.id)
      const rows = inMemoryStore.risks.get(req.params.id) || []
      summary = {
        total: rows.length,
        critical: project?.criticalRiskCount ?? rows.filter(r => r.riskLevel === 'CRITICAL').length,
        high: project?.highRiskCount ?? rows.filter(r => r.riskLevel === 'HIGH').length,
        medium: project?.mediumRiskCount ?? rows.filter(r => r.riskLevel === 'MEDIUM').length,
        low: project?.lowRiskCount ?? rows.filter(r => r.riskLevel === 'LOW').length,
        unknown: project?.unknownRiskCount ?? rows.filter(r => r.riskLevel === 'UNKNOWN').length,
        averageRiskScore: project?.averageRiskScore ?? 12
      }
    }
    res.json({ projectId: req.params.id, summary })
  } catch (err) {
    res.json({ projectId: req.params.id, summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0, averageRiskScore: 0 } })
  }
}

exports.getRiskByDependency = async (req, res, next) => {
  try {
    const projectId = req.params.id
    const depId = req.params.dependencyId
    if (mongoose.connection.readyState !== 1) {
      const rows = inMemoryStore.risks.get(projectId) || []
      const row = rows.find(r => r.dependencyId === depId || r._id === depId)
      if (row) return res.json({ risk: row })
      return res.status(404).json({ message: 'Risk not found' })
    }
    const query = { projectId, $or: [{ dependencyId: depId }] }
    if (mongoose.Types.ObjectId.isValid(depId)) {
      query.$or.push({ _id: depId })
    }
    const row = await RiskAnalysis.findOne(query).lean()
    if (!row) return res.status(404).json({ message: 'Risk not found' })
    res.json({ risk: row })
  } catch (err) { next(err) }
}
