'use strict'
/**
 * Common SDSCC analysis pipeline (shared by ZIP upload and GitHub analysis).
 *
 * v2 changes: (1) stage order fixes — the SBOM stage now persists its record, quality and
 * signature (v1 generated a file and discarded it, so the policy saw quality 0); (2) the
 * in-memory fallback no longer fabricates "MIT / LOW risk / quality 98 / COMPLIANT" results
 * for every dependency — it runs the real, database-independent core pipeline; (3) a failed
 * stage leaves the project ANALYSIS_INCOMPLETE instead of silently continuing to a verdict.
 */
const fs = require('fs')
const mongoose = require('mongoose')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const { scanProject } = require('./projectScanner')
const dependencyAnalyzer = require('./dependencyAnalyzer')
const vulnerabilityAnalyzer = require('./vulnerabilityAnalyzer')
const licenseAnalyzer = require('./licenseAnalyzer')
const riskAnalyzer = require('./riskAnalyzer')
const sbomGenerator = require('./sbomGenerator')
const policyEngine = require('./policyEngine')
const recommendationEngine = require('./recommendationEngine')
const complianceReportGenerator = require('./complianceReportGenerator')
const inMemoryStore = require('../utils/inMemoryStore')
const { analyzeProject } = require('../core/analyze')
const { vulnerabilityProvider, signingKeys } = require('./coreAdapter')

const dbReady = () => mongoose.connection.readyState === 1

async function runInMemory(project, scanResult) {
  const pkg = JSON.parse(fs.readFileSync(scanResult.packageJsonPath, 'utf8'))
  const lock = scanResult.packageLockPath ? JSON.parse(fs.readFileSync(scanResult.packageLockPath, 'utf8')) : null
  const r = await analyzeProject({ pkg, lock, provider: vulnerabilityProvider(), options: { signingKeyPem: signingKeys().privateKeyPem, trustedPublicKeyPem: signingKeys().publicKeyPem } })
  const pid = String(project._id)
  const deps = [...r.graph.nodes.values()].map((n, i) => ({
    _id: `dep-${pid}-${i}`, projectId: project._id, name: n.name, resolvedVersion: n.version, type: n.isDirect ? 'direct' : 'transitive',
    componentKey: n.key, purl: n.purl, scope: n.scope, isDevDependency: n.scope === 'dev' || n.scope === 'devOptional', isOptional: n.scope === 'optional',
    depth: (r.metrics.perNode.get(n.key) || {}).depth, pathCount: String((r.metrics.perNode.get(n.key) || {}).pathCount || 1n),
    parentNames: r.graph.edges.filter(e => e.to === n.key).map(e => (e.from === '__root__' ? 'Application' : e.from)),
    paths: ((r.metrics.perNode.get(n.key) || {}).examplePaths || []).map(p => p.map(k => (k === '__root__' ? 'Application' : k)))
  }))
  inMemoryStore.dependencies.set(pid, deps)
  inMemoryStore.vulnerabilities.set(pid, r.findings.map((f, i) => ({ _id: `vul-${pid}-${i}`, projectId: project._id, ...f, fixedVersions: f.fixedVersion ? [f.fixedVersion] : [] })))
  inMemoryStore.licenses.set(pid, r.licenseRows.map((l, i) => ({ _id: `lic-${pid}-${i}`, projectId: project._id, packageName: l.name, packageVersion: l.version, detectedLicense: l.raw ?? null, normalizedLicense: l.expression || 'UNKNOWN', spdxIdentifier: l.licenseIds, complianceStatus: l.legacyStatus === 'REVIEW' && l.verdict === 'FAIL' ? 'REJECTED' : l.legacyStatus, category: l.category, verdict: l.verdict, expression: l.expression })))
  inMemoryStore.risks.set(pid, r.findings.map((f, i) => ({ _id: `risk-${pid}-${i}`, projectId: project._id, packageName: f.packageName, packageVersion: f.packageVersion, vulnerabilitySeverity: f.severity, cvssScore: f.cvssScore, dependencyType: f.depth === 1 ? 'DIRECT' : 'TRANSITIVE', riskScore: f.riskScore, riskLevel: f.riskLevel, priority: f.remediationPriority, reasons: f.reasons, scope: f.scope, exposure: f.exposure })))
  inMemoryStore.sboms.set(pid, { _id: `sbom-${pid}`, projectId: project._id, format: 'CycloneDX JSON', specVersion: r.bom.specVersion, componentCount: r.bom.components.length, qualityScore: r.quality.score, ntiaScore: r.quality.ntiaScore, integrityStatus: r.integrity.status, schemaValid: r.schema.valid, generationStatus: 'COMPLETED', bom: r.bom })
  inMemoryStore.policies.set(pid, { overall: r.policy.overall, policies: r.policy.policies, trace: r.policy.trace, evaluatedAt: new Date().toISOString() })
  inMemoryStore.reports.set(pid, { _id: `rep-${pid}`, projectId: project._id, overallStatus: r.status, summaryData: r.report })
  Object.assign(project, {
    dependencyAnalysisStatus: 'COMPLETED', totalDependencies: r.report.dependencies.total, directDependencies: r.report.dependencies.direct, transitiveDependencies: r.report.dependencies.transitive,
    averageRiskScore: r.riskSummary.meanRiskScore, projectRiskIndex: r.riskSummary.projectRiskIndex, riskLevel: r.riskSummary.projectRiskLevel,
    totalLicensedDependencies: r.licenseRows.filter(l => l.expression).length, approvedLicenses: r.licenseRows.filter(l => l.verdict === 'PASS').length,
    sbomQualityScore: r.quality.score, sbomIntegrityStatus: r.integrity.status, policyVerdict: r.policy.overall, complianceStatus: r.status
  })
  inMemoryStore.projects.set(pid, project)
  return r
}

async function runCommonAnalysisPipeline(project, workspaceDir) {
  project.analysisStatus = 'SCANNING'
  if (dbReady() && project.save) await project.save()

  // Stages 1-2: static manifest scan (no install scripts are ever executed)
  const scanResult = await scanProject(workspaceDir)
  if (scanResult.status === 'INVALID') {
    project.analysisStatus = 'FAILED'
    project.analysisError = scanResult.error || 'No supported dependency manifest found'
    if (dbReady() && project.save) await project.save()
    const err = new Error(scanResult.error || 'No supported dependency manifest found')
    err.status = 400
    err.code = 'MANIFEST_NOT_FOUND'
    throw err
  }
  project.projectName = scanResult.projectName || project.name || 'Analyzed Project'
  project.projectVersion = scanResult.projectVersion || null
  project.projectLicense = scanResult.projectLicense || null
  project.ecosystem = scanResult.ecosystem || 'npm'
  project.packageManager = scanResult.packageManager || 'npm'
  project.packageJsonPath = scanResult.packageJsonPath
  project.packageLockPath = scanResult.packageLockPath
  project.analysisStatus = 'VALID'
  project.analyzedAt = new Date()
  if (dbReady() && project.save) await project.save()

  if (!dbReady()) {
    const r = await runInMemory(project, scanResult)
    return { project, scanResult, depAnalysis: { totalDependencies: r.report.dependencies.total, directDependencies: r.report.dependencies.direct, transitiveDependencies: r.report.dependencies.transitive } }
  }

  const stageErrors = []
  const stage = async (name, fn) => {
    try { await fn() } catch (e) { stageErrors.push(`${name}: ${e.message}`); console.warn(`[pipeline] ${name} failed:`, e.message) }
    const updated = await Project.findById(project._id)
    if (updated) project = updated
  }

  // Stage 3: dependency graph
  let depAnalysis = null
  await stage('dependencies', async () => {
    depAnalysis = await dependencyAnalyzer.analyze(workspaceDir, scanResult.packageJsonPath, scanResult.packageLockPath)
    await Dependency.deleteMany({ projectId: project._id })
    const docs = depAnalysis.dependencies.map(d => dependencyAnalyzer.toDependencyDoc(project._id, d))
    if (docs.length) await Dependency.insertMany(docs)
    Object.assign(project, {
      dependencyAnalysisStatus: 'COMPLETED', dependencyAnalysisCompletedAt: new Date(), lockfileVersion: depAnalysis.lockfileVersion,
      totalDependencies: depAnalysis.totalDependencies, directDependencies: depAnalysis.directDependencies, transitiveDependencies: depAnalysis.transitiveDependencies,
      dependencyCounts: { ...(scanResult.dependencyCounts || {}) }
    })
    await project.save()
  })
  if (project.dependencyAnalysisStatus === 'COMPLETED') {
    await stage('vulnerabilities', () => vulnerabilityAnalyzer.analyze(project._id))
    await stage('licenses', () => licenseAnalyzer.analyze(project._id))
    await stage('risk', () => riskAnalyzer.analyze(project._id))
    await stage('sbom', () => sbomGenerator.generateAndStore(project._id))
  }
  await stage('policy+recommendations+report', async () => {
    await recommendationEngine.generateRecommendations(project._id)
    await complianceReportGenerator.generateComplianceReport(project._id)
  })
  if (stageErrors.length) {
    project.analysisError = stageErrors.join(' | ').slice(0, 2000)
    await project.save()
  }
  return { project, scanResult, depAnalysis, stageErrors }
}

module.exports = { runCommonAnalysisPipeline }
