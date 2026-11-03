'use strict'
/**
 * SBOM quality.
 *  - assessQuality (v2): NTIA minimum elements + graph integrity + licence/hash coverage.
 *  - calculateQuality (v1, legacy): share of components with a name and a version; kept for
 *    API compatibility only (it rates an SBOM without identifiers or relationships as 100).
 */
const { assessQuality } = require('../core/sbomQuality')

function calculateQuality(bom) {
  const components = bom.components || []
  const totalRequired = components.length * 2
  let validCount = 0
  const missingMetadata = []
  const duplicateMap = new Map()
  for (const c of components) {
    const hasName = !!c.name; const hasVersion = !!c.version
    if (hasName) validCount++
    if (hasVersion) validCount++
    if (!hasName || !hasVersion) missingMetadata.push({ component: c.name || 'UNKNOWN', missing: [!hasName ? 'name' : null, !hasVersion ? 'version' : null].filter(Boolean) })
    const key = `${c.name}@${c.version}`
    duplicateMap.set(key, (duplicateMap.get(key) || 0) + 1)
  }
  const duplicates = []
  for (const [k, v] of duplicateMap.entries()) if (v > 1) duplicates.push(k)
  const score = totalRequired === 0 ? 100 : Math.round((validCount / totalRequired) * 100)
  const status = score >= 90 ? 'GOOD' : score >= 60 ? 'FAIR' : 'POOR'
  return { score, status, totalComponents: components.length, validComponents: Math.round(validCount / 2), missingMetadata, duplicateComponents: duplicates, warnings: [] }
}

module.exports = { calculateQuality, assessQuality }
