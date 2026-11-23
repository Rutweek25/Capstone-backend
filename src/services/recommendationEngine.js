'use strict'
/**
 * Recommendation engine (SDSCC v2) — advisory only; never edits the analysed project.
 *
 * v1 emitted one recommendation per advisory with "Upgrade X to <every fixed version found
 * in the advisory, including other packages and ecosystems> or later". v2 emits one action
 * per vulnerable component with the minimal version that clears *all* its advisories, the
 * size of the jump (patch/minor/major, breaking or not), how it can be applied
 * (lockfile refresh / direct bump / npm "overrides" / no fix) and orders actions by risk
 * reduction per unit of effort.
 */
const Recommendation = require('../models/Recommendation')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const Vulnerability = require('../models/Vulnerability')
const License = require('../models/License')
const RiskAnalysis = require('../models/RiskAnalysis')
const SBOM = require('../models/SBOM')
const { evaluatePolicies } = require('./policyEngine')

const PRIORITY_OF = { CRITICAL: 'CRITICAL', HIGH: 'HIGH', MEDIUM: 'MEDIUM', LOW: 'LOW', NONE: 'INFO', UNKNOWN: 'MEDIUM' }
const RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 }
const HOW = {
  LOCK_REFRESH: 'Regenerate the lockfile (e.g. `npm update <pkg>`): every declared range already admits the fixed release.',
  DIRECT_BUMP: 'Raise the version range in package.json, then reinstall.',
  OVERRIDE: 'An intermediate package pins an older range: upgrade that parent, or add an npm "overrides" entry.',
  MANUAL: 'Dependency is declared through a git/file/tarball spec: update the source reference manually.',
  NO_FIX: 'No patched release exists: remove, replace or isolate the package and monitor the advisory.'
}

async function generateRecommendations(projectId) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')
  const [risks, vulns, licenses, sbom] = await Promise.all([
    RiskAnalysis.find({ projectId }).lean(), Vulnerability.find({ projectId }).lean(), License.find({ projectId }).lean(), SBOM.findOne({ projectId }).lean()
  ])
  let policyEval = null
  try { policyEval = await evaluatePolicies(projectId) } catch (e) { policyEval = null }
  await Recommendation.deleteMany({ projectId })
  const recDocs = []

  // 1. security: one consolidated action per vulnerable component
  const byComp = new Map()
  for (const r of risks) {
    const k = `${r.packageName}@${r.packageVersion}`
    if (!byComp.has(k)) byComp.set(k, [])
    byComp.get(k).push(r)
  }
  const vulnById = new Map(vulns.map(v => [String(v._id), v]))
  const actions = []
  for (const [, rs] of byComp) {
    const top = rs.reduce((a, r) => (r.riskScore > a.riskScore ? r : a), rs[0])
    const ids = rs.map(r => (vulnById.get(String(r.vulnerabilityId)) || {}).vulnerabilityId).filter(Boolean)
    const rp = rs.reduce((a, r) => a + (r.remediationPriority || r.riskScore || 0), 0)
    const fixability = top.fixability || (top.safeVersion ? 'LOCK_REFRESH' : 'NO_FIX')
    const effort = { LOCK_REFRESH: 1, DIRECT_BUMP: 2, OVERRIDE: 3, MANUAL: 3, NO_FIX: 5 }[fixability] + (top.breaking ? 1 : 0)
    const action = top.safeVersion
      ? `Upgrade ${top.packageName} ${top.packageVersion} -> ${top.safeVersion} (${top.upgradeType || 'upgrade'}${top.breaking ? ', breaking' : ''}). ${HOW[fixability]}` +
        (fixability === 'OVERRIDE' ? ` Example: "overrides": { "${top.packageName}": "${top.safeVersion}" }` : '')
      : `${HOW.NO_FIX} Advisories: ${ids.join(', ')}.`
    actions.push({ ratio: rp / effort, doc: {
      projectId, dependencyId: top.dependencyId, vulnerabilityId: top.vulnerabilityId, category: 'SECURITY', priority: PRIORITY_OF[top.riskLevel] || 'MEDIUM',
      title: `${rs.length} advisor${rs.length > 1 ? 'ies' : 'y'} in ${top.packageName}@${top.packageVersion}`,
      description: `${ids.slice(0, 6).join(', ')}${ids.length > 6 ? ', ...' : ''}. Highest contextual risk ${top.riskScore} (${top.riskLevel}); scope ${top.scope || 'n/a'}, depth ${top.depth ?? 'n/a'}.`,
      reason: (top.reasons || []).join(' '), packageName: top.packageName, currentVersion: top.packageVersion,
      recommendedVersion: top.safeVersion || 'No fix available', action, riskScore: top.riskScore, riskLevel: top.riskLevel, status: 'OPEN'
    } })
  }
  actions.sort((a, b) => b.ratio - a.ratio)
  recDocs.push(...actions.map(a => a.doc))

  // 2. licences
  for (const lic of licenses) {
    if (lic.verdict === 'FAIL' || lic.complianceStatus === 'REJECTED') {
      recDocs.push({ projectId, dependencyId: lic.dependencyId, category: 'LICENSE', priority: 'HIGH', title: `Licence incompatible: ${lic.packageName}`, description: `${lic.packageName}@${lic.packageVersion} is licensed ${lic.expression || lic.normalizedLicense} (${lic.category}).`, reason: `Licence verdict FAIL for scope ${lic.scope || 'prod'} under the project's outbound licence.`, packageName: lic.packageName, currentVersion: lic.packageVersion, recommendedVersion: 'N/A', action: 'Replace the component, obtain a commercial licence/exception, or change the distribution model.', riskScore: 80, riskLevel: 'HIGH', status: 'OPEN' })
    } else if (lic.verdict === 'REVIEW' || (!lic.verdict && lic.complianceStatus === 'REVIEW')) {
      const unknown = !lic.expression
      recDocs.push({ projectId, dependencyId: lic.dependencyId, category: 'LICENSE', priority: unknown ? 'LOW' : 'MEDIUM', title: unknown ? `Unidentified licence in ${lic.packageName}` : `Licence review needed for ${lic.packageName}`, description: unknown ? `No machine-readable licence for ${lic.packageName}@${lic.packageVersion}.` : `${lic.packageName} uses ${lic.expression} (${lic.category}).`, reason: unknown ? 'Licence metadata missing or not SPDX-resolvable.' : 'Copyleft or unclassified licence obligations require review.', packageName: lic.packageName, currentVersion: lic.packageVersion, recommendedVersion: 'N/A', action: unknown ? 'Inspect the package LICENSE file and record an SPDX expression.' : `Review the obligations of ${lic.expression} before distribution.`, riskScore: unknown ? 35 : 50, riskLevel: unknown ? 'LOW' : 'MEDIUM', status: 'OPEN' })
    }
  }

  // 3. SBOM
  if (!sbom) {
    recDocs.push({ projectId, category: 'SBOM', priority: 'HIGH', title: 'SBOM not generated', description: 'No CycloneDX SBOM exists for this analysis.', reason: 'Policy SBOM-001 cannot be satisfied without an SBOM.', packageName: project.projectName || 'Project Root', currentVersion: project.projectVersion || 'n/a', recommendedVersion: 'N/A', action: 'Generate the signed CycloneDX 1.6 SBOM.', riskScore: 70, riskLevel: 'HIGH', status: 'OPEN' })
  } else if (sbom.integrityStatus === 'MODIFIED') {
    recDocs.push({ projectId, category: 'SBOM', priority: 'CRITICAL', title: 'SBOM signature verification failed', description: 'The stored SBOM no longer matches its Ed25519 signature / canonical digest.', reason: 'Possible tampering or corruption.', packageName: project.projectName || 'Project Root', currentVersion: project.projectVersion || 'n/a', recommendedVersion: 'N/A', action: 'Regenerate and re-sign the SBOM; investigate who modified the stored artefact.', riskScore: 90, riskLevel: 'CRITICAL', status: 'OPEN' })
  } else if (typeof sbom.qualityScore === 'number' && sbom.qualityScore < 90) {
    recDocs.push({ projectId, category: 'SBOM', priority: sbom.qualityScore < 60 ? 'HIGH' : 'MEDIUM', title: 'SBOM completeness below target', description: `Quality ${sbom.qualityScore}/100 (NTIA ${sbom.ntiaScore ?? 'n/a'}).`, reason: 'Some NTIA minimum elements (e.g. supplier) or licence/hash data are incomplete.', packageName: project.projectName || 'Project Root', currentVersion: project.projectVersion || 'n/a', recommendedVersion: 'N/A', action: 'Enable registry enrichment (LICENSE_REGISTRY_ENRICHMENT=true) and regenerate the SBOM.', riskScore: 40, riskLevel: 'MEDIUM', status: 'OPEN' })
  }

  // 4. policy verdict explanations
  if (policyEval && Array.isArray(policyEval.trace)) {
    for (const t of policyEval.trace.filter(x => x.verdict === 'FAIL')) {
      recDocs.push({ projectId, category: 'POLICY', priority: 'CRITICAL', title: `Policy ${t.ruleId} failed`, description: t.description ? `Violated rule: ${t.description} (observed value ${t.value}).` : t.ruleId, reason: `Observed ${t.value} ${t.op || ''} ${t.threshold ?? ''}`.trim(), packageName: project.projectName || 'Project Root', currentVersion: project.projectVersion || 'n/a', recommendedVersion: 'N/A', action: 'Resolve the findings listed under this rule to restore compliance.', riskScore: 95, riskLevel: 'CRITICAL', status: 'OPEN' })
    }
  }

  const createdDocs = recDocs.length ? await Recommendation.insertMany(recDocs) : []
  const count = p => createdDocs.filter(r => r.priority === p).length
  return { recommendations: createdDocs, summary: { total: createdDocs.length, critical: count('CRITICAL'), high: count('HIGH'), medium: count('MEDIUM'), low: count('LOW'), info: count('INFO'), open: createdDocs.filter(r => r.status === 'OPEN').length } }
}

module.exports = { generateRecommendations, RANK }
