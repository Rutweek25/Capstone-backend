'use strict'
/**
 * Licence analyzer (SDSCC v2).
 *
 * v1 re-extracted the uploaded ZIP and, for every dependency, re-parsed the whole lockfile and
 * walked the extracted tree looking for an entry whose "name" field matched — but lockfile v2/v3
 * entries carry no "name" (only aliases do), so nearly every licence came back UNKNOWN. Its
 * normaliser split expressions on OR/AND without semantics, missed modern identifiers
 * (GPL-3.0-only, AGPL-3.0, 0BSD, BlueOak-1.0.0, ...) and threw a TypeError on legacy
 * {type, url} licence objects, aborting the stage.
 *
 * v2 reads the licence captured per component at dependency-analysis time (one lockfile
 * parse), optionally enriches missing ones from the npm registry, parses SPDX expressions and
 * evaluates them on the PASS/REVIEW/FAIL lattice against the project's outbound licence.
 */
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const License = require('../models/License')
const { analyzeLicense, normalize } = require('../core/spdx')
const { NpmRegistryMetadata } = require('../core/registry')
const { keyOfDep } = require('./coreAdapter')

// Human-readable form of the raw npm license metadata (string, array or legacy {type, url} object);
// the raw value itself stays on the Dependency document (licenseRaw) for analysis.
function licenseDisplay(raw) {
  if (raw == null || raw === '') return null
  if (typeof raw === 'string') return raw
  if (Array.isArray(raw)) return raw.map(licenseDisplay).filter(Boolean).join(' OR ') || null
  if (typeof raw === 'object') return raw.type || raw.name || raw.id || null
  return String(raw)
}

// ---- v1-compatible helpers (kept for API/test compatibility; implemented on the v2 engine)
const DEFAULT_POLICY = {
  approved: ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Unlicense', 'CC0-1.0', '0BSD', 'BlueOak-1.0.0', 'Python-2.0', 'Zlib', 'BSL-1.0', 'MIT-0', 'CC-BY-4.0', 'CC-BY-3.0'],
  review: ['MPL-2.0', 'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0-only', 'LGPL-3.0-or-later', 'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later', 'EPL-2.0'],
  rejected: ['AGPL-3.0-only', 'AGPL-3.0-or-later', 'SSPL-1.0', 'LicenseRef-UNLICENSED']
}
function normalizeLicenseString(raw) {
  const n = normalize(raw)
  if (!n.ast) return { normalized: 'UNKNOWN', spdx: null }
  const ids = []
  const walk = a => { if (a.type === 'LICENSE') ids.push(a.id); else { walk(a.left); walk(a.right) } }
  walk(n.ast)
  return { normalized: n.expression, spdx: ids.length === 1 ? ids[0] : ids }
}

const LEGACY = { PASS: 'APPROVED', REVIEW: 'REVIEW', FAIL: 'REJECTED' }

async function analyze(projectId, options = {}) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')
  if (project.dependencyAnalysisStatus !== 'COMPLETED') throw new Error('Dependency analysis must be completed before license analysis')

  const deps = await Dependency.find({ projectId }).lean()

  // optional registry enrichment for components whose lockfile entry has no licence
  const enrich = options.enrich ?? (process.env.LICENSE_REGISTRY_ENRICHMENT === 'true')
  let enrichment = null
  if (enrich) {
    const nodes = deps.map(d => ({ name: d.name, version: d.resolvedVersion, license: d.licenseRaw ?? null, isWorkspace: false, unresolved: !d.resolvedVersion, _id: d._id }))
    const md = options.metadataProvider || new NpmRegistryMetadata({ baseUrl: process.env.NPM_REGISTRY_URL })
    enrichment = await md.enrich(nodes)
    const updates = nodes.filter(n => n.licenseSource === 'registry')
    for (const n of updates) await Dependency.updateOne({ _id: n._id }, { $set: { licenseRaw: n.license, licenseSource: 'registry', publisher: n.publisher || null } })
    const byId = new Map(updates.map(n => [String(n._id), n]))
    for (const d of deps) { const u = byId.get(String(d._id)); if (u) { d.licenseRaw = u.license; d.licenseSource = 'registry' } }
  }

  await License.deleteMany({ projectId })
  const ctx = { projectLicense: project.projectLicense || null, distribution: process.env.SDSCC_DISTRIBUTION || 'distributed', weakCopyleft: process.env.SDSCC_WEAK_COPYLEFT || 'REVIEW' }
  const summary = { totalDependencies: deps.length, detected: 0, unknown: 0, approved: 0, review: 0, rejected: 0, byCategory: {} }
  const docs = deps.map(d => {
    const r = analyzeLicense(d.licenseRaw ?? null, { ...ctx, scope: d.scope })
    const detected = !!r.expression
    const legacy = detected ? LEGACY[r.verdict] : (r.verdict === 'PASS' ? 'APPROVED' : 'UNKNOWN')
    // buckets are disjoint (approved / review / rejected / unknown); an undeclared licence on a
    // build-time-only package is APPROVED, not double-counted as unknown
    if (detected) summary.detected++
    if (legacy === 'UNKNOWN') summary.unknown++
    if (legacy === 'APPROVED') summary.approved++
    if (legacy === 'REVIEW') summary.review++
    if (legacy === 'REJECTED') summary.rejected++
    summary.byCategory[r.category] = (summary.byCategory[r.category] || 0) + 1
    return {
      projectId, dependencyId: d._id, componentKey: keyOfDep(d), packageName: d.name, packageVersion: d.resolvedVersion,
      detectedLicense: licenseDisplay(d.licenseRaw), normalizedLicense: r.expression || 'UNKNOWN', spdxIdentifier: r.licenseIds.length === 1 ? r.licenseIds[0] : (r.licenseIds.length ? r.licenseIds : null),
      licenseSource: d.licenseRaw == null ? null : (d.licenseSource || 'package-lock'),
      detectionStatus: detected ? 'DETECTED' : 'UNKNOWN', complianceStatus: legacy,
      expression: r.expression, normalizationStatus: r.status, category: r.category, verdict: r.verdict, effectiveLicense: r.effectiveLicense, scope: d.scope
    }
  })
  if (docs.length) await License.insertMany(docs)

  const SBOM = require('../models/SBOM')
  const sbom = await SBOM.findOne({ projectId })
  if (sbom) { sbom.generationStatus = 'STALE'; await sbom.save(); project.sbomStatus = 'STALE' }

  project.licenseAnalysisStatus = 'COMPLETED'
  project.licenseAnalysisCompletedAt = new Date()
  project.totalLicensedDependencies = summary.detected
  project.approvedLicenses = summary.approved
  project.reviewLicenses = summary.review
  project.unknownLicenses = summary.unknown
  project.rejectedLicenses = summary.rejected
  await project.save()
  return { results: docs, summary, enrichment }
}

module.exports = { analyze, normalizeLicenseString, DEFAULT_POLICY }
