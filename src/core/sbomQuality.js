'use strict'
/**
 * SDSCC v2 — SBOM quality assessment against the NTIA "Minimum Elements for a Software Bill of
 * Materials" (2021) data fields, plus graph-integrity and enrichment indicators.
 *
 *   Q_NTIA = 100 * (1/7) * sum_k c_k      over the seven NTIA data fields
 *   Q_ext  = 100 * mean(licence coverage, hash coverage, graph integrity)
 *   Q      = 0.7 * Q_NTIA + 0.3 * Q_ext
 *
 * v1 only checked that each component had a name and a version, so an SBOM with no
 * identifiers, no relationships and an inverted graph still scored 100.
 */

function coverage(items, pred) {
  if (!items.length) return 1
  let k = 0
  for (const x of items) if (pred(x)) k++
  return k / items.length
}

function flattenComponents(list, out = []) {
  for (const c of list || []) { out.push(c); if (Array.isArray(c.components)) flattenComponents(c.components, out) }
  return out
}

function assessQuality(bom, { schemaValid = null } = {}) {
  // CycloneDX allows nested components (e.g. cyclonedx-npm nests installed copies): flatten them
  const comps = flattenComponents(Array.isArray(bom.components) ? bom.components : [])
  const meta = bom.metadata || {}
  const refs = new Set(comps.map(c => c['bom-ref']).filter(Boolean))
  if (meta.component && meta.component['bom-ref']) refs.add(meta.component['bom-ref'])
  const deps = Array.isArray(bom.dependencies) ? bom.dependencies : []
  const depRefs = new Set(deps.map(d => d.ref))
  let dangling = 0; let totalRefs = 0
  for (const d of deps) {
    for (const r of [d.ref, ...(d.dependsOn || [])]) { totalRefs++; if (!refs.has(r)) dangling++ }
  }

  const ntia = {
    supplier: coverage(comps, c => !!((c.supplier && c.supplier.name) || c.publisher || c.author || (c.authors && c.authors.length) || (c.manufacturer && c.manufacturer.name))),
    componentName: coverage(comps, c => !!c.name),
    version: coverage(comps, c => !!c.version),
    uniqueIdentifiers: coverage(comps, c => !!(c.purl || c.cpe || c.swid || c.omniborId || c.swhid)),
    dependencyRelationships: comps.length ? coverage(comps, c => depRefs.has(c['bom-ref'])) * (totalRefs ? 1 - dangling / totalRefs : 0) : 1,
    authorOfSbomData: (meta.authors && meta.authors.length) || meta.author || (meta.tools && ((meta.tools.components && meta.tools.components.length) || (Array.isArray(meta.tools) && meta.tools.length))) ? 1 : 0,
    timestamp: meta.timestamp ? 1 : 0
  }
  const extended = {
    licenses: coverage(comps, c => Array.isArray(c.licenses) && c.licenses.length > 0),
    hashes: coverage(comps, c => Array.isArray(c.hashes) && c.hashes.length > 0),
    graphIntegrity: totalRefs ? 1 - dangling / totalRefs : (comps.length ? 0 : 1)
  }
  const qNtia = 100 * Object.values(ntia).reduce((a, b) => a + b, 0) / 7
  const qExt = 100 * Object.values(extended).reduce((a, b) => a + b, 0) / 3
  let score = 0.7 * qNtia + 0.3 * qExt
  if (schemaValid === false) score = Math.min(score, 50)
  const status = score >= 90 ? 'GOOD' : score >= 60 ? 'FAIR' : 'POOR'

  const seen = new Map()
  for (const c of comps) { const k = c.purl || `${c.name}@${c.version}`; seen.set(k, (seen.get(k) || 0) + 1) }
  return {
    score: Math.round(score * 10) / 10,
    ntiaScore: Math.round(qNtia * 10) / 10,
    extendedScore: Math.round(qExt * 10) / 10,
    status,
    ntia, extended,
    totalComponents: comps.length,
    danglingReferences: dangling,
    duplicateComponents: [...seen.entries()].filter(([, v]) => v > 1).map(([k]) => k),
    schemaValid
  }
}

module.exports = { assessQuality }
