'use strict'
/**
 * Final compliance report (SDSCC v2, report version 2.0).
 * v1 defaulted a missing SBOM to quality 100 / VERIFIED inside the report while the policy
 * engine treated the same gap as quality 0 (FAIL), and reported COMPLIANT even when the
 * vulnerability scan had failed. v2 reports exactly what was measured and is fail-closed.
 */
const fs = require('fs')
const path = require('path')
const ComplianceReport = require('../models/ComplianceReport')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const Vulnerability = require('../models/Vulnerability')
const License = require('../models/License')
const SBOM = require('../models/SBOM')
const Recommendation = require('../models/Recommendation')
const { evaluatePolicies } = require('./policyEngine')
const { generateRecommendations } = require('./recommendationEngine')

const countBy = (arr, f) => arr.reduce((m, x) => { const k = f(x); m[k] = (m[k] || 0) + 1; return m }, {})

async function generateComplianceReport(projectId) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')
  if (project.analysisStatus !== 'VALID') return { overallStatus: 'ANALYSIS_INCOMPLETE', message: 'Project scanning has not been completed.' }

  let recs = await Recommendation.find({ projectId }).lean()
  if (!recs.length) { try { recs = (await generateRecommendations(projectId)).recommendations || [] } catch (e) { recs = [] } }
  const [deps, vulns, licenses, sbomDoc] = await Promise.all([
    Dependency.find({ projectId }).lean(), Vulnerability.find({ projectId }).lean(), License.find({ projectId }).lean(), SBOM.findOne({ projectId }).lean()
  ])
  let policyEval
  try { policyEval = await evaluatePolicies(projectId) } catch (e) { policyEval = { overall: 'REVIEW', status: 'ANALYSIS_INCOMPLETE', policies: {}, trace: [], incompleteStages: ['policy'] } }
  const overallStatus = policyEval.status || { FAIL: 'NON_COMPLIANT', REVIEW: 'REVIEW_REQUIRED', PASS: 'COMPLIANT' }[policyEval.overall] || 'ANALYSIS_INCOMPLETE'

  const reportContent = {
    reportVersion: '2.0',
    generatedAt: new Date().toISOString(),
    project: { id: project._id, name: project.projectName || project.name, version: project.projectVersion || null, license: project.projectLicense || null, ecosystem: project.ecosystem || 'npm', lockfileVersion: project.lockfileVersion || null, scanDate: project.analyzedAt || project.createdAt },
    dependencies: {
      total: deps.length, direct: deps.filter(d => d.type === 'direct').length, transitive: deps.filter(d => d.type === 'transitive').length,
      byScope: countBy(deps, d => d.scope || (d.isDevDependency ? 'dev' : 'prod')), maxDepth: deps.reduce((a, d) => Math.max(a, d.depth || 0), 0),
      inCycles: deps.filter(d => d.inCycle).length, unresolved: deps.filter(d => d.unresolved).length
    },
    vulnerabilities: { total: vulns.length, critical: vulns.filter(v => v.severity === 'CRITICAL').length, high: vulns.filter(v => v.severity === 'HIGH').length, medium: vulns.filter(v => v.severity === 'MEDIUM' || v.severity === 'MODERATE').length, low: vulns.filter(v => v.severity === 'LOW').length, bySeverity: countBy(vulns, v => v.severity || 'UNKNOWN'), imputedSeverity: vulns.filter(v => v.severityImputed).length, malicious: vulns.filter(v => v.malicious).length, scanStatus: project.vulnerabilityAnalysisStatus || 'NOT_RUN', scanError: project.vulnerabilityAnalysisError || null },
    licenses: { total: licenses.length, byCategory: countBy(licenses, l => l.category || 'UNKNOWN'), byVerdict: countBy(licenses, l => l.verdict || 'UNKNOWN'), legacy: countBy(licenses, l => l.complianceStatus) },
    sbom: sbomDoc ? { format: sbomDoc.format, specVersion: sbomDoc.specVersion, componentCount: sbomDoc.componentCount, qualityScore: sbomDoc.qualityScore, ntiaScore: sbomDoc.ntiaScore, schemaValid: sbomDoc.schemaValid, integrityStatus: sbomDoc.integrityStatus, signature: sbomDoc.signatureAlgorithm, generatedAt: sbomDoc.generatedAt } : { generated: false },
    risk: { model: 'CSR-2.0', projectRiskIndex: project.projectRiskIndex ?? null, riskMass: project.riskMass ?? null, meanRiskScore: project.averageRiskScore ?? null, critical: project.criticalRiskCount || 0, high: project.highRiskCount || 0, medium: project.mediumRiskCount || 0, low: project.lowRiskCount || 0 },
    policies: policyEval.policies,
    policyTrace: policyEval.trace,
    recommendations: { total: recs.length, ...countBy(recs, r => r.priority), open: recs.filter(r => r.status === 'OPEN').length },
    compliance: { status: overallStatus, policyVerdict: policyEval.overall, incompleteStages: policyEval.incompleteStages || [] }
  }

  const reportsDir = path.join(__dirname, '../../reports')
  await fs.promises.mkdir(reportsDir, { recursive: true })
  const filePath = path.join(reportsDir, `report-${project._id}-${Date.now()}.json`)
  await fs.promises.writeFile(filePath, JSON.stringify(reportContent, null, 2), 'utf8')
  const rc = reportContent.recommendations
  const reportDoc = await ComplianceReport.create({
    projectId: project._id, reportType: 'FINAL_COMPLIANCE_REPORT', reportVersion: '2.0', generatedAt: new Date(), overallStatus,
    riskScore: project.projectRiskIndex ?? 0, policyStatus: policyEval.policies,
    recommendationCount: { total: rc.total, critical: rc.CRITICAL || 0, high: rc.HIGH || 0, medium: rc.MEDIUM || 0, low: rc.LOW || 0, open: rc.open },
    filePath, format: 'JSON', generationStatus: 'COMPLETED', summaryData: reportContent
  })
  return { report: reportDoc, summary: reportContent }
}

module.exports = { generateComplianceReport }
