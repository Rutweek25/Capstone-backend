/**
 * Risk Analyzer
 *
 * This module computes a contextual risk score for each vulnerability in a project.
 * The model is project-defined and uses weighted inputs. It is NOT CVSS.
 *
 * Weights (project-defined):
 *  - Vulnerability Severity: 50%
 *  - Dependency Context: 20%
 *  - Fix Availability: 15%
 *  - License/Policy Impact: 15%
 *
 * Severity mapping (if CVSS absent):
 *  CRITICAL -> 100, HIGH -> 80, MEDIUM -> 60, LOW -> 30, UNKNOWN -> 0
 */

const Vulnerability = require('../models/Vulnerability')
const Dependency = require('../models/Dependency')
const License = require('../models/License')
const RiskAnalysis = require('../models/RiskAnalysis')
const Project = require('../models/Project')

const WEIGHTS = {
  severity: 0.50,
  context: 0.20,
  fix: 0.15,
  license: 0.15
}

function severityToScore(vuln){
  if (typeof vuln.cvssScore === 'number') {
    // 0-10 -> 0-100
    return Math.max(0, Math.min(100, (vuln.cvssScore / 10) * 100))
  }
  const s = (vuln.severity || 'UNKNOWN').toUpperCase()
  const map = { CRITICAL: 100, HIGH: 80, MEDIUM: 60, LOW: 30, UNKNOWN: 0 }
  return map[s] || 0
}

function dependencyContextScore(dep){
  if (!dep) return { score: 0, label: 'UNKNOWN' }
  const type = (dep.type || '').toLowerCase()
  let base = 50
  if (type === 'direct') base = 80
  else if (type === 'transitive') base = 50
  // multiple paths increases importance modestly
  const paths = (dep.paths || []).length || 0
  const boost = Math.min(10, Math.max(0, (paths - 1) * 5))
  return { score: Math.min(100, base + boost), label: type.toUpperCase() || 'UNKNOWN' }
}

function fixAvailabilityScore(vuln){
  const hasFix = Array.isArray(vuln.fixedVersions) && vuln.fixedVersions.length > 0
  return { score: hasFix ? 100 : 0, hasFix }
}

function licenseImpactScore(licenseStatus){
  if (!licenseStatus) return { score: 25, label: 'UNKNOWN' }
  const map = { APPROVED: 0, REVIEW: 50, UNKNOWN: 25 }
  return { score: map[licenseStatus] ?? 25, label: licenseStatus }
}

function scoreToLevel(score){
  if (score >= 90) return 'CRITICAL'
  if (score >= 70) return 'HIGH'
  if (score >= 40) return 'MEDIUM'
  if (score >= 1) return 'LOW'
  return 'UNKNOWN'
}

async function analyze(projectId){
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')

  // gather vulnerabilities for project
  const vulns = await Vulnerability.find({ projectId }).lean()

  // clear previous risk analysis
  await RiskAnalysis.deleteMany({ projectId })

  const results = []

  for (const v of vulns){
    const dep = v.dependencyId ? await Dependency.findById(v.dependencyId).lean() : null
    const lic = v.dependencyId ? await License.findOne({ projectId, dependencyId: v.dependencyId }).lean() : null

    const sevScore = severityToScore(v)
    const ctx = dependencyContextScore(dep)
    const fix = fixAvailabilityScore(v)
    const licImpact = licenseImpactScore(lic ? lic.complianceStatus : null)

    // Weighted sum
    const raw = (sevScore * WEIGHTS.severity) + (ctx.score * WEIGHTS.context) + (fix.score * WEIGHTS.fix) + (licImpact.score * WEIGHTS.license)
    const riskScore = Math.round(Math.max(0, Math.min(100, raw)))
    const riskLevel = scoreToLevel(riskScore)

    const reasons = []
    reasons.push(`Vulnerability severity is ${v.severity || 'UNKNOWN'}.`)
    if (typeof v.cvssScore === 'number') reasons.push(`CVSS score is ${v.cvssScore}.`)
    reasons.push(`Dependency is ${ctx.label || 'UNKNOWN'}.`)
    reasons.push(fix.hasFix ? 'A fixed version is available.' : 'No fixed version information available.')
    reasons.push(`License status is ${lic ? lic.complianceStatus || 'UNKNOWN' : 'UNKNOWN'}.`)

    const doc = await RiskAnalysis.create({
      projectId,
      dependencyId: v.dependencyId,
      vulnerabilityId: v._id,
      packageName: v.packageName,
      packageVersion: v.packageVersion,
      vulnerabilitySeverity: v.severity,
      cvssScore: v.cvssScore,
      dependencyType: ctx.label,
      dependencyPaths: dep ? (dep.paths || []) : [],
      fixAvailable: fix.hasFix,
      licenseStatus: lic ? lic.complianceStatus : null,
      riskScore,
      riskLevel,
      priority: riskScore,
      reasons,
      calculatedAt: new Date()
    })

    results.push(doc)
  }

  // update project aggregates
  const agg = await RiskAnalysis.aggregate([
    { $match: { projectId: project._id } },
    { $group: { _id: '$riskLevel', count: { $sum: 1 }, avg: { $avg: '$riskScore' } } }
  ])

  const counts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0, UNKNOWN:0 }
  let total = 0, totalScore = 0
  for (const a of agg){
    counts[a._id] = a.count
    total += a.count
    totalScore += (a.avg || 0) * a.count
  }
  const averageRiskScore = total ? Math.round(totalScore / total) : 0

  project.riskAnalysisStatus = 'COMPLETED'
  project.riskAnalysisCompletedAt = new Date()
  project.criticalRiskCount = counts.CRITICAL || 0
  project.highRiskCount = counts.HIGH || 0
  project.mediumRiskCount = counts.MEDIUM || 0
  project.lowRiskCount = counts.LOW || 0
  project.unknownRiskCount = counts.UNKNOWN || 0
  project.averageRiskScore = averageRiskScore
  await project.save()

  return { results, summary: { total, critical: project.criticalRiskCount, high: project.highRiskCount, medium: project.mediumRiskCount, low: project.lowRiskCount, unknown: project.unknownRiskCount, averageRiskScore } }
}

module.exports = { analyze, WEIGHTS, severityToScore, dependencyContextScore, fixAvailabilityScore, licenseImpactScore, scoreToLevel }
