'use strict'
/**
 * Validate a BOM against the official CycloneDX 1.6 JSON schema (with the SPDX and JSF
 * sub-schemas).
 *
 * The schema declares "uniqueItems": true on the root `components` and `dependencies` arrays,
 * which generic validators check with pairwise deep-equality (quadratic in the number of
 * components; it dominated end-to-end time on large projects). We compile the schema without
 * those two keywords and check them exactly in linear time instead: two JSON values are deep-
 * equal iff their RFC 8785 canonical forms are identical, so a hash set of canonical strings
 * decides uniqueItems with the same verdict.
 */
const { jcs } = require('./sbom')
let validator = null

function getValidator() {
  if (validator !== null) return validator
  try {
    const Ajv = require('ajv')
    const addFormats = require('ajv-formats')
    const ajv = new Ajv({ strict: false, allErrors: false, validateFormats: true, logger: false })
    addFormats(ajv)
    ajv.addSchema(require('./data/spdx.schema.json'), 'spdx.schema.json')
    ajv.addSchema(require('./data/jsf-0.82.schema.json'), 'jsf-0.82.schema.json')
    const schema = JSON.parse(JSON.stringify(require('./data/bom-1.6.schema.json')))
    delete schema.properties.components.uniqueItems
    delete schema.properties.dependencies.uniqueItems
    validator = ajv.compile(schema)
  } catch (e) {
    validator = false
  }
  return validator
}

function firstDuplicate(arr) {
  const seen = new Set()
  for (let i = 0; i < arr.length; i++) {
    const k = jcs(arr[i])
    if (seen.has(k)) return i
    seen.add(k)
  }
  return -1
}

function validateBom(bom) {
  const v = getValidator()
  if (!v) return { valid: null, errors: ['schema validator unavailable'] }
  if (!v(bom)) return { valid: false, errors: (v.errors || []).slice(0, 5).map(e => `${e.instancePath} ${e.message}`) }
  for (const key of ['components', 'dependencies']) {
    if (Array.isArray(bom[key])) {
      const d = firstDuplicate(bom[key])
      if (d >= 0) return { valid: false, errors: [`/${key} must NOT have duplicate items (item ${d})`] }
    }
  }
  return { valid: true, errors: [] }
}

module.exports = { validateBom }
