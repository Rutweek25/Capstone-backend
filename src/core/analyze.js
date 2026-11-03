'use strict'
/**
 * SDSCC v2 — pure, database-independent analysis pipeline.
 *   manifest + lockfile -> component graph -> structural metrics -> licences -> OSV findings
 *   -> fixes -> contextual risk -> remediation plan -> CycloneDX SBOM (+ signature)
 *   -> quality -> policy verdict -> report
 * The Express services persist the result; the CLI writes it to disk (CI/CD use).
 */
const { buildGraph, ROOT_KEY } = require('./lockfileGraph')
const { computeMetrics } = require('./graphMetrics')
const { analyzeLicense, legacyStatus } = require('./spdx')
const { scanComponents } = require('./osv')
const { computeFixes, buildPlan } = require('./remediation')
const { scoreFindings, aggregate, DEFAULT_PARAMS } = require('./risk')
const { buildCycloneDX, sign, verify, digest } = require('./sbom')
const { assessQuality } = require('./sbomQuality')
const { validateBom } = require('./schemaValidator')
const policy = require('./policy')

async function analyzeProject({ pkg, lock, provider = null, options = {} }) {
  const timings = {}
  const t0 = process.hrtime.bigint()
  let last = t0
  const lap = name => { const now = process.hrtime.bigint(); timings[name] = Number(now - last) / 1e6; last = now }

  const graph = buildGraph(lock, pkg)
  lap('graph')
  const metrics = computeMetrics(graph, { maxExamplePaths: options.maxExamplePaths || 3 })
  lap('metrics')

  let enrichment = null
  if (options.metadataProvider) enrichment = await options.metadataProvider.enrich(graph.nodes.values())
  lap('enrichment')

  const licenseCtx = { projectLicense: pkg.license || null, distribution: options.distribution || 'distributed', weakCopyleft: options.weakCopyleft || 'REVIEW' }
  const licenses = new Map()
  for (const n of graph.nodes.values()) licenses.set(n.key, analyzeLicense(n.license, { ...licenseCtx, scope: n.scope }))
  if (pkg.license) licenses.set(ROOT_KEY, analyzeLicense(pkg.license, licenseCtx))
  lap('licenses')

  const incompleteStages = []
  if (!graph.lockfileVersion) incompleteStages.push('inventory: no lockfile, transitive dependencies unknown')
  const unresolved = [...graph.nodes.values()].filter(n => n.unresolved)
  if (unresolved.length) incompleteStages.push(`inventory: ${unresolved.length} declared dependencies missing from lockfile`)

  let scan = { findings: [], complete: false, errors: [{ stage: 'vulnerability', message: 'no vulnerability provider configured' }], provider: null }
  if (provider) scan = await scanComponents([...graph.nodes.values()], provider)
  if (!scan.complete) incompleteStages.push('vulnerability: ' + (scan.errors[0] ? scan.errors[0].message : 'incomplete'))
  lap('vulnerabilities')

  const fixes = computeFixes(scan.findings, graph)
  const scored = scoreFindings(scan.findings, graph.nodes, metrics.perNode, fixes, options.riskParams || DEFAULT_PARAMS)
  const plan = buildPlan(scored, fixes)
  const riskSummary = aggregate(scored)
  lap('risk')

  let bom = buildCycloneDX(graph, { licenses, metrics: metrics.perNode, timestamp: options.timestamp })
  const schema = options.validateSchema === false ? { valid: null, errors: [] } : validateBom(bom)
  let integrity = { status: 'UNSIGNED', digest: digest(bom) }
  if (options.signingKeyPem) {
    bom = sign(bom, options.signingKeyPem)
    const v = verify(bom, options.trustedPublicKeyPem || null)
    integrity = { status: v.valid ? 'VERIFIED' : 'MODIFIED', digest: digest(bom), algorithm: 'Ed25519/JSF over JCS (RFC 8785)' }
  }
  const quality = assessQuality(bom, { schemaValid: schema.valid })
  lap('sbom')

  const licenseRows = [...graph.nodes.values()].map(n => ({ componentKey: n.key, name: n.name, version: n.version, scope: n.scope, ...licenses.get(n.key), legacyStatus: legacyStatus(licenses.get(n.key)) }))
  const rules = policy.mergeRules(options.customPolicies || [])
  const policyResult = policy.evaluate({
    findings: scored,
    licenses: licenseRows,
    components: [...graph.nodes.values()],
    sbom: { score: quality.score, integrityFailed: integrity.status === 'MODIFIED' ? 1 : 0 },
    evidence: { incompleteStages: incompleteStages.length }
  }, rules)
  const status = policy.complianceStatus(policyResult, incompleteStages.some(s => s.startsWith('vulnerability')))
  lap('policy')
  timings.total = Number(process.hrtime.bigint() - t0) / 1e6

  const countBy = (arr, f) => arr.reduce((m, x) => { const k = f(x); m[k] = (m[k] || 0) + 1; return m }, {})
  const comps = [...graph.nodes.values()]
  const report = {
    reportVersion: '2.0',
    generatedAt: options.timestamp || new Date().toISOString(),
    project: { name: graph.root.name, version: graph.root.version, license: pkg.license || null, ecosystem: 'npm', lockfileVersion: graph.lockfileVersion },
    dependencies: {
      total: comps.length, direct: comps.filter(n => n.isDirect).length, transitive: comps.filter(n => !n.isDirect).length,
      byScope: countBy(comps, n => n.scope), maxDepth: metrics.summary.maxDepth, cyclicComponents: metrics.summary.cyclicNodes, edges: graph.edges.length
    },
    vulnerabilities: { total: scored.length, bySeverity: countBy(scored, f => f.severity), imputedSeverity: scored.filter(f => f.severityImputed).length, provider: scan.provider },
    risk: riskSummary,
    licenses: { byCategory: countBy(licenseRows, r => r.category), byVerdict: countBy(licenseRows, r => r.verdict), byStatus: countBy(licenseRows, r => r.status) },
    sbom: { format: 'CycloneDX JSON', specVersion: bom.specVersion, components: bom.components.length, schemaValid: schema.valid, quality: quality.score, ntia: quality.ntiaScore, integrity: integrity.status },
    remediation: { actions: plan.entries.length, byFixability: countBy(plan.entries, e => e.fixability) },
    enrichment,
    policy: { overall: policyResult.overall, policies: policyResult.policies },
    compliance: { status, incompleteStages },
    timingsMs: timings
  }
  return { graph, metrics, licenses, licenseRows, scan, fixes, findings: scored, plan, riskSummary, bom, schema, integrity, quality, policy: policyResult, status, incompleteStages, report, timings }
}

module.exports = { analyzeProject }
