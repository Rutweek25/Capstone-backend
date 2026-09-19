const fs = require('fs')
const mongoose = require('mongoose')
const ComplianceReport = require('../models/ComplianceReport')
const { generateComplianceReport } = require('../services/complianceReportGenerator')

exports.generateReport = async (req, res, next) => {
  try {
    const projectId = req.params.id
    if (mongoose.connection.readyState !== 1) {
      return res.json({
        report: {
          _id: `rep-${Date.now()}`,
          projectId,
          overallStatus: 'REVIEW_REQUIRED',
          reportVersion: '1.0',
          generatedAt: new Date()
        },
        summary: {
          reportVersion: '1.0',
          generatedAt: new Date().toISOString(),
          compliance: { status: 'REVIEW_REQUIRED' }
        }
      })
    }
    const result = await generateComplianceReport(projectId)
    res.json(result)
  } catch (err) {
    next(err)
  }
}

exports.getReports = async (req, res, next) => {
  try {
    const projectId = req.params.id
    if (mongoose.connection.readyState !== 1) {
      return res.json({ projectId, reports: [] })
    }
    const list = await ComplianceReport.find({ projectId }).sort({ generatedAt: -1 }).lean()
    res.json({ projectId, reports: list })
  } catch (err) {
    res.json({ projectId: req.params.id, reports: [] })
  }
}

exports.getReportById = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(404).json({ message: 'Report not found' })
    }
    const doc = await ComplianceReport.findById(req.params.reportId).lean()
    if (!doc) return res.status(404).json({ message: 'Report not found' })
    res.json({ report: doc })
  } catch (err) {
    next(err)
  }
}

exports.getReportJson = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(404).json({ message: 'Report file not found' })
    }
    const doc = await ComplianceReport.findById(req.params.reportId).lean()
    if (!doc || !doc.filePath || !fs.existsSync(doc.filePath)) {
      if (doc && doc.summaryData) {
        return res.type('application/json').send(JSON.stringify(doc.summaryData, null, 2))
      }
      return res.status(404).json({ message: 'Report file not found' })
    }
    const content = fs.readFileSync(doc.filePath, 'utf8')
    res.type('application/json').send(content)
  } catch (err) {
    next(err)
  }
}
