const fs = require('fs')
const path = require('path')
const mongoose = require('mongoose')
const ComplianceReport = require('../models/ComplianceReport')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const Vulnerability = require('../models/Vulnerability')
const License = require('../models/License')
const RiskAnalysis = require('../models/RiskAnalysis')
const SBOM = require('../models/SBOM')
const Recommendation = require('../models/Recommendation')
const { evaluatePolicies } = require('./policyEngine')
const { generateRecommendations } = require('./recommendationEngine')

async function generateComplianceReport(projectId) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')

  // Check analysis completion
  if (project.analysisStatus !== 'VALID') {
    return {
      overallStatus: 'ANALYSIS_INCOMPLETE',
      message: 'Project scanning has not been completed.'
    }
  }

  // Ensure fresh recommendations exist
  let recs = await Recommendation.find({ projectId }).lean()
  if (!recs || recs.length === 0) {
    try {
      const recRes = await generateRecommendations(projectId)
      recs = recRes.recommendations || []
    } catch (e) {
      recs = []
    }
  }

  // Load analysis data
  const deps = await Dependency.find({ projectId }).lean()
  const vulns = await Vulnerability.find({ projectId }).lean()
  const licenses = await License.find({ projectId }).lean()
  const risks = await RiskAnalysis.find({ projectId }).lean()
  const sbomDoc = await SBOM.findOne({ projectId }).lean()

  let policyEval = null
  try {
    policyEval = await evaluatePolicies(projectId)
  } catch (e) {
    policyEval = { overall: 'REVIEW', policies: {} }
  }

  // Map compliance status from Policy Engine
  let overallStatus = 'ANALYSIS_INCOMPLETE'
  if (policyEval && policyEval.overall) {
    if (policyEval.overall === 'FAIL') overallStatus = 'NON_COMPLIANT'
    else if (policyEval.overall === 'REVIEW') overallStatus = 'REVIEW_REQUIRED'
    else if (policyEval.overall === 'PASS') overallStatus = 'COMPLIANT'
  }

  // Summaries
  const depSummary = {
    total: deps.length,
    direct: deps.filter(d => d.type === 'direct').length,
    transitive: deps.filter(d => d.type === 'transitive').length,
    dev: deps.filter(d => d.isDevDependency).length,
    production: deps.filter(d => !d.isDevDependency).length
  }

  const vulnSummary = {
    total: vulns.length,
    critical: vulns.filter(v => (v.severity||'').toUpperCase().includes('CRITICAL')).length,
    high: vulns.filter(v => (v.severity||'').toUpperCase().includes('HIGH')).length,
    medium: vulns.filter(v => (v.severity||'').toUpperCase().includes('MEDIUM')).length,
    low: vulns.filter(v => (v.severity||'').toUpperCase().includes('LOW')).length
  }

  const licSummary = {
    total: licenses.length,
    approved: licenses.filter(l => l.complianceStatus === 'APPROVED').length,
    review: licenses.filter(l => l.complianceStatus === 'REVIEW').length,
    unknown: licenses.filter(l => l.complianceStatus === 'UNKNOWN').length
  }

  const sbomSummary = sbomDoc ? {
    format: sbomDoc.format || 'CycloneDX JSON',
    specVersion: sbomDoc.specVersion || '1.4',
    componentCount: sbomDoc.componentCount || deps.length,
    qualityScore: sbomDoc.qualityScore || 100,
    integrityStatus: sbomDoc.integrityStatus || 'VERIFIED',
    generatedAt: sbomDoc.generatedAt
  } : { format: 'CycloneDX JSON', specVersion: '1.4', componentCount: 0, qualityScore: 0, integrityStatus: 'UNKNOWN' }

  const riskSummary = {
    averageRiskScore: project.averageRiskScore || 0,
    critical: project.criticalRiskCount || 0,
    high: project.highRiskCount || 0,
    medium: project.mediumRiskCount || 0,
    low: project.lowRiskCount || 0
  }

  const recSummary = {
    total: recs.length,
    critical: recs.filter(r => r.priority === 'CRITICAL').length,
    high: recs.filter(r => r.priority === 'HIGH').length,
    medium: recs.filter(r => r.priority === 'MEDIUM').length,
    low: recs.filter(r => r.priority === 'LOW').length,
    open: recs.filter(r => r.status === 'OPEN').length
  }

  const reportContent = {
    reportVersion: '1.0',
    generatedAt: new Date().toISOString(),
    project: {
      id: project._id,
      name: project.projectName || project.name,
      version: project.projectVersion || '1.0.0',
      ecosystem: project.ecosystem || 'npm',
      packageManager: project.packageManager || 'npm',
      scanDate: project.analyzedAt || project.createdAt
    },
    dependencies: depSummary,
    vulnerabilities: vulnSummary,
    licenses: licSummary,
    sbom: sbomSummary,
    risk: riskSummary,
    policies: policyEval ? policyEval.policies : {},
    recommendations: recSummary,
    compliance: {
      status: overallStatus,
      policyVerdict: policyEval ? policyEval.overall : 'UNKNOWN'
    }
  }

  // Ensure backend/reports directory exists
  const reportsDir = path.join(__dirname, '../../reports')
  await fs.promises.mkdir(reportsDir, { recursive: true })

  const fileName = `report-${project._id}-${Date.now()}.json`
  const filePath = path.join(reportsDir, fileName)

  await fs.promises.writeFile(filePath, JSON.stringify(reportContent, null, 2), 'utf8')

  // Save report document in MongoDB
  const reportDoc = await ComplianceReport.create({
    projectId: project._id,
    reportType: 'FINAL_COMPLIANCE_REPORT',
    reportVersion: '1.0',
    generatedAt: new Date(),
    overallStatus,
    riskScore: project.averageRiskScore || 0,
    policyStatus: policyEval ? policyEval.policies : {},
    recommendationCount: recSummary,
    filePath,
    format: 'JSON',
    generationStatus: 'COMPLETED',
    summaryData: reportContent
  })

  return { report: reportDoc, summary: reportContent }
}

module.exports = { generateComplianceReport }
