'use strict'
/**
 * Risk analyzer (SDSCC v2, model CSR-2.0).
 *
 * v1 used  R = 0.5·S + 0.2·C + 0.15·F + 0.15·L  where F = 100 when a fix exists (so a fix
 * *raised* the risk), L mixed licence status into security risk, UNKNOWN severity scored 0
 * (and, because of the OSV batch defect, every severity was UNKNOWN), a CVSS 10.0 issue in a
 * transitive dependency without a fix scored 60 (MEDIUM), and the project figure was the mean
 * (adding a LOW finding lowered project risk). It also issued two database queries per finding.
 *
 * v2 separates contextual security risk (severity x graph exposure) from remediation priority
 * (risk x actionability), keeps licence compliance out of security risk and aggregates
 * monotonically. The v1 helpers below are retained only for backward compatibility.
 */
const Vulnerability = require('../models/Vulnerability')
const Dependency = require('../models/Dependency')
const License = require('../models/License')
const RiskAnalysis = require('../models/RiskAnalysis')
const Project = require('../models/Project')
const { scoreFindings, aggregate, DEFAULT_PARAMS } = require('../core/risk')
const { computeFixes } = require('../core/remediation')
const { graphFromDependencies, metricsFromDependencies, keyOfDep } = require('./coreAdapter')

// ---- v1 helpers (legacy API, unchanged semantics)
const WEIGHTS = { severity: 0.50, context: 0.20, fix: 0.15, license: 0.15 }
function severityToScore(vuln) {
  if (typeof vuln.cvssScore === 'number') return Math.max(0, Math.min(100, (vuln.cvssScore / 10) * 100))
  const map = { CRITICAL: 100, HIGH: 80, MEDIUM: 60, LOW: 30, UNKNOWN: 0 }
  return map[(vuln.severity || 'UNKNOWN').toUpperCase()] || 0
}
function dependencyContextScore(dep) {
  if (!dep) return { score: 0, label: 'UNKNOWN' }
  const type = (dep.type || '').toLowerCase()
  const base = type === 'direct' ? 80 : 50
  const boost = Math.min(10, Math.max(0, ((dep.paths || []).length - 1) * 5))
  return { score: Math.min(100, base + boost), label: type.toUpperCase() || 'UNKNOWN' }
}
function fixAvailabilityScore(vuln) { const hasFix = Array.isArray(vuln.fixedVersions) && vuln.fixedVersions.length > 0; return { score: hasFix ? 100 : 0, hasFix } }
function licenseImpactScore(status) { if (!status) return { score: 25, label: 'UNKNOWN' }; const map = { APPROVED: 0, REVIEW: 50, UNKNOWN: 25 }; return { score: map[status] ?? 25, label: status } }
function scoreToLevel(score) { if (score >= 90) return 'CRITICAL'; if (score >= 70) return 'HIGH'; if (score >= 40) return 'MEDIUM'; if (score >= 1) return 'LOW'; return 'UNKNOWN' }

async function analyze(projectId, options = {}) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')

  const [vulns, deps, licenses] = await Promise.all([
    Vulnerability.find({ projectId }).lean(),
    Dependency.find({ projectId }).lean(),
    License.find({ projectId }).lean()
  ])
  const graph = graphFromDependencies(project, deps)
  const metrics = metricsFromDependencies(deps)
  const licByDep = new Map(licenses.map(l => [String(l.dependencyId), l]))
  const depById = new Map(deps.map(d => [String(d._id), d]))

  const findings = vulns.map(v => {
    const d = v.dependencyId ? depById.get(String(v.dependencyId)) : null
    return {
      _vulnId: v._id, _depId: v.dependencyId, componentKey: v.componentKey || (d ? keyOfDep(d) : `${v.packageName}@${v.packageVersion}`),
      packageName: v.packageName, packageVersion: v.packageVersion, vulnerabilityId: v.vulnerabilityId,
      cvssScore: typeof v.cvssScore === 'number' ? v.cvssScore : null, cvssVersion: v.cvssVersion, severity: v.severity || 'UNKNOWN',
      severityImputed: v.severityImputed ?? (typeof v.cvssScore !== 'number'), malicious: !!v.malicious,
      affectedRanges: v.affectedRanges || [], affectedVersions: v.affectedVersions || [],
      fixedVersion: v.fixedVersion || (v.fixedVersions && v.fixedVersions[0]) || null, fixAvailable: !!(v.fixedVersion || (v.fixedVersions && v.fixedVersions.length))
    }
  }).filter(f => graph.nodes.has(f.componentKey))

  const fixes = computeFixes(findings, graph)
  const scored = scoreFindings(findings, graph.nodes, metrics, fixes, options.params || DEFAULT_PARAMS)

  await RiskAnalysis.deleteMany({ projectId })
  const docs = scored.map(f => {
    const fx = fixes.get(f.componentKey) || {}
    const m = metrics.get(f.componentKey) || {}
    const lic = f._depId ? licByDep.get(String(f._depId)) : null
    return {
      projectId, dependencyId: f._depId, vulnerabilityId: f._vulnId, packageName: f.packageName, packageVersion: f.packageVersion,
      vulnerabilitySeverity: f.severity, cvssScore: f.cvssScore, dependencyType: graph.nodes.get(f.componentKey).isDirect ? 'DIRECT' : 'TRANSITIVE',
      dependencyPaths: (m.examplePaths || []).map(p => p.map(k => (k === '__root__' ? 'Application' : k))), fixAvailable: f.fixAvailable,
      licenseStatus: lic ? lic.complianceStatus : null, riskScore: f.riskScore, riskLevel: f.riskLevel, priority: f.remediationPriority,
      reasons: f.reasons, modelVersion: f.modelVersion, scope: f.scope, depth: f.depth, pathCount: f.pathCount, exposure: f.exposure,
      cvssBand: f.cvssBand, remediationPriority: f.remediationPriority, fixability: fx.fixability, safeVersion: fx.safeVersion,
      upgradeType: fx.upgradeType, breaking: fx.breaking, introducers: f.introducers, severityImputed: f.severityImputed, malicious: f.malicious,
      calculatedAt: new Date()
    }
  })
  if (docs.length) await RiskAnalysis.insertMany(docs)

  const agg = aggregate(scored)
  project.riskAnalysisStatus = 'COMPLETED'
  project.riskAnalysisCompletedAt = new Date()
  project.criticalRiskCount = agg.counts.CRITICAL
  project.highRiskCount = agg.counts.HIGH
  project.mediumRiskCount = agg.counts.MEDIUM
  project.lowRiskCount = agg.counts.LOW
  project.unknownRiskCount = agg.counts.UNKNOWN
  project.averageRiskScore = agg.meanRiskScore // kept for the existing dashboard
  project.projectRiskIndex = agg.projectRiskIndex
  project.riskMass = agg.riskMass
  await project.save()

  return { results: docs, summary: { total: scored.length, critical: agg.counts.CRITICAL, high: agg.counts.HIGH, medium: agg.counts.MEDIUM, low: agg.counts.LOW, unknown: agg.counts.UNKNOWN, averageRiskScore: agg.meanRiskScore, projectRiskIndex: agg.projectRiskIndex, projectRiskLevel: agg.projectRiskLevel, riskMass: agg.riskMass } }
}

module.exports = { analyze, WEIGHTS, severityToScore, dependencyContextScore, fixAvailabilityScore, licenseImpactScore, scoreToLevel }
