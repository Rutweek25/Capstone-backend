function calculateQuality(bom) {
  // Required fields per component: name, version
  // For each component count how many required fields are present
  const components = bom.components || []
  const totalRequired = components.length * 2 // name + version
  let validCount = 0
  const missingMetadata = []
  const duplicateMap = new Map()
  for (const c of components) {
    const hasName = !!c.name
    const hasVersion = !!c.version
    if (hasName) validCount++
    if (hasVersion) validCount++
    if (!hasName || !hasVersion) missingMetadata.push({ component: c.name || 'UNKNOWN', missing: [!hasName ? 'name' : null, !hasVersion ? 'version' : null].filter(Boolean) })
    const key = `${c.name}@${c.version}`
    duplicateMap.set(key, (duplicateMap.get(key) || 0) + 1)
  }

  const duplicates = []
  for (const [k, v] of duplicateMap.entries()) if (v > 1) duplicates.push(k)

  const score = totalRequired === 0 ? 100 : Math.round((validCount / totalRequired) * 100)
  let status = 'UNKNOWN'
  if (score >= 90) status = 'GOOD'
  else if (score >= 60) status = 'FAIR'
  else status = 'POOR'

  return {
    score,
    status,
    totalComponents: components.length,
    validComponents: Math.round(validCount / 2),
    missingMetadata,
    duplicateComponents: duplicates,
    warnings: []
  }
}

module.exports = { calculateQuality }
