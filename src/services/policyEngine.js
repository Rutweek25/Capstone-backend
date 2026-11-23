'use strict'
/**
 * Policy engine (SDSCC v2): policy-as-code over the PASS ⊑ REVIEW ⊑ FAIL lattice.
 *
 * v1 hard-coded three checks and ignored the Policy collection entirely (custom rules were
 * stored but never applied), gated security on the compressed v1 risk levels (CRITICAL was
 * nearly unreachable), and treated a missing vulnerability scan as a pass. v2 evaluates the
 * default rule set plus the project owner's enabled Policy documents, returns an explanation
 * trace, and is fail-closed on missing evidence.
 */
const Policy = require('../models/Policy')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const RiskAnalysis = require('../models/RiskAnalysis')
const License = require('../models/License')
const core = require('../core/policy')

// kept for backward compatibility with v1 consumers
const DEFAULTS = {
  SECURITY: { critical: 'FAIL', high: 'REVIEW', medium: 'PASS', low: 'PASS' },
  LICENSE: { APPROVED: 'PASS', REVIEW: 'REVIEW', UNKNOWN: 'REVIEW', REJECTED: 'FAIL' },
  SBOM: { qualityGood: 'PASS', qualityFair: 'REVIEW', qualityPoor: 'FAIL', integrityVerified: 'PASS', integrityModified: 'FAIL' }
}

async function incompleteStages(project) {
  const stages = []
  if (project.dependencyAnalysisStatus !== 'COMPLETED') stages.push('dependencies')
  if (project.vulnerabilityAnalysisStatus !== 'COMPLETED') stages.push('vulnerabilities')
  if (project.licenseAnalysisStatus !== 'COMPLETED') stages.push('licenses')
  if (project.riskAnalysisStatus !== 'COMPLETED') stages.push('risk')
  // Same inventory evidence as the core engine (core/analyze.js), so the web app and the CLI agree:
  // without a lockfile, or with declared dependencies missing from it, the inventory is incomplete.
  if (project.dependencyAnalysisStatus === 'COMPLETED') {
    if (!project.lockfileVersion) stages.push('inventory: no lockfile, transitive dependencies unknown')
    const unresolved = await Dependency.countDocuments({ projectId: project._id, unresolved: true })
    if (unresolved) stages.push(`inventory: ${unresolved} declared dependencies missing from lockfile`)
  }
  return stages
}

async function evaluatePolicies(projectId) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')
  if (project.dependencyAnalysisStatus !== 'COMPLETED' || project.analysisStatus !== 'VALID' || !project.analyzedAt) {
    return { overall: 'REVIEW', status: 'ANALYSIS_INCOMPLETE', reason: 'Required analysis has not been completed.', policies: {}, trace: [] }
  }
  const [risks, licenses, custom] = await Promise.all([
    RiskAnalysis.find({ projectId }).lean(),
    License.find({ projectId }).lean(),
    project.ownerId ? Policy.find({ ownerId: project.ownerId, enabled: true }).lean() : Promise.resolve([])
  ])
  const missing = await incompleteStages(project)
  const ctx = {
    findings: risks.map(r => ({ riskLevel: r.riskLevel, scope: r.scope || 'prod', severityImputed: !!r.severityImputed, malicious: !!r.malicious, riskScore: r.riskScore, cvssBand: r.cvssBand })),
    licenses: licenses.map(l => ({ verdict: l.verdict || (l.complianceStatus === 'APPROVED' ? 'PASS' : l.complianceStatus === 'REJECTED' ? 'FAIL' : 'REVIEW'), category: l.category, scope: l.scope })),
    sbom: project.sbomQualityScore == null ? {} : { score: project.sbomQualityScore, integrityFailed: project.sbomIntegrityStatus === 'MODIFIED' ? 1 : 0 },
    evidence: { incompleteStages: missing.length }
  }
  const result = core.evaluate(ctx, core.mergeRules(custom))
  const status = core.complianceStatus(result, missing.includes('vulnerabilities'))
  project.policyVerdict = result.overall
  project.complianceStatus = status
  await project.save()
  return { overall: result.overall, status, policies: result.policies, trace: result.trace, incompleteStages: missing, evaluatedAt: new Date().toISOString() }
}

module.exports = { evaluatePolicies, DEFAULTS }
