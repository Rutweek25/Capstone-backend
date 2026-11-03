'use strict'
/**
 * Bridges persisted MongoDB documents and the pure SDSCC v2 core engine (src/core).
 * Every analysis stage can run on its own (as the REST API exposes them) by rebuilding the
 * component graph from the stored Dependency documents instead of re-extracting the upload.
 */
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const { ROOT_KEY, npmPurl } = require('../core/lockfileGraph')
const { OsvHttpProvider, OsvLocalProvider } = require('../core/osv')

const keyOfDep = d => d.componentKey || `${d.name}@${d.resolvedVersion == null ? '' : d.resolvedVersion}`

/** Rebuild the component graph (nodes + typed, spec-carrying edges) from Dependency docs. */
function graphFromDependencies(project, deps) {
  const nodes = new Map()
  const edges = []
  for (const d of deps) {
    const key = keyOfDep(d)
    nodes.set(key, {
      key, name: d.name, version: d.resolvedVersion || null, purl: d.purl || npmPurl(d.name, d.resolvedVersion),
      scope: d.scope || (d.isDevDependency ? 'dev' : (d.isOptional ? 'optional' : 'prod')),
      isDirect: d.type === 'direct', integrity: d.integrity || null, resolved: d.resolved || null,
      license: d.licenseRaw !== undefined ? d.licenseRaw : null, locations: d.locations || [],
      unresolved: !d.resolvedVersion, hasInstallScript: !!d.hasInstallScript, publisher: d.publisher || null,
      _id: d._id
    })
  }
  for (const d of deps) {
    const to = keyOfDep(d)
    const pe = Array.isArray(d.parentEdges) && d.parentEdges.length
      ? d.parentEdges
      : (d.parentNames || d.parents || []).map(p => ({ from: p === 'Application' ? ROOT_KEY : p, spec: p === 'Application' ? d.requestedVersion : null, type: d.isDevDependency ? 'dev' : 'prod' }))
    for (const e of pe) edges.push({ from: e.from === 'Application' ? ROOT_KEY : e.from, to, spec: e.spec == null ? null : e.spec, type: e.type || 'prod' })
  }
  return {
    lockfileVersion: project && project.lockfileVersion ? project.lockfileVersion : null,
    root: { key: ROOT_KEY, name: (project && (project.projectName || project.name)) || 'application', version: (project && project.projectVersion) || null, license: (project && project.projectLicense) || null },
    nodes, edges, missing: [], warnings: []
  }
}

/** Structural metrics persisted at dependency-analysis time. */
function metricsFromDependencies(deps) {
  const m = new Map()
  for (const d of deps) {
    let pc = 1n
    try { pc = BigInt(d.pathCount || 1) } catch (e) { pc = 1n }
    m.set(keyOfDep(d), {
      depth: d.depth != null ? d.depth : (d.type === 'direct' ? 1 : 2), pathCount: pc,
      log10Paths: d.log10Paths != null ? d.log10Paths : Math.log10(Number(pc) || 1),
      introducers: d.introducers || [], examplePaths: (d.paths || []).map(p => p.map(k => (k === 'Application' ? ROOT_KEY : k))),
      inCycle: !!d.inCycle
    })
  }
  return m
}

/**
 * Vulnerability data source. OSV_MIRROR_FILE / OSV_MIRROR_DIR select the offline mirror
 * (air-gapped / reproducible mode); otherwise the public OSV API with id hydration.
 */
let localProvider = null
function vulnerabilityProvider() {
  if (process.env.OSV_MIRROR_FILE || process.env.OSV_MIRROR_DIR) {
    if (!localProvider) localProvider = new OsvLocalProvider({ file: process.env.OSV_MIRROR_FILE, dir: process.env.OSV_MIRROR_DIR })
    return localProvider
  }
  return new OsvHttpProvider({ baseUrl: process.env.OSV_API_URL || 'https://api.osv.dev' })
}

/**
 * Ed25519 signing key for SBOM attestations. Read from SDSCC_SIGNING_KEY (PEM) or from
 * <SDSCC_KEY_DIR|backend/keys>/sbom-signing-key.pem (created with 0600 permissions on first use).
 */
let keyCache = null
function signingKeys() {
  if (keyCache) return keyCache
  let privateKeyPem = process.env.SDSCC_SIGNING_KEY ? process.env.SDSCC_SIGNING_KEY.replace(/\\n/g, '\n') : null
  if (!privateKeyPem) {
    const dir = process.env.SDSCC_KEY_DIR || path.join(__dirname, '../../keys')
    const file = path.join(dir, 'sbom-signing-key.pem')
    if (fs.existsSync(file)) privateKeyPem = fs.readFileSync(file, 'utf8')
    else {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
      const { privateKey } = crypto.generateKeyPairSync('ed25519')
      privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' })
      fs.writeFileSync(file, privateKeyPem, { mode: 0o600 })
    }
  }
  const publicKeyPem = crypto.createPublicKey(crypto.createPrivateKey(privateKeyPem)).export({ type: 'spki', format: 'pem' })
  keyCache = { privateKeyPem, publicKeyPem }
  return keyCache
}

module.exports = { keyOfDep, graphFromDependencies, metricsFromDependencies, vulnerabilityProvider, signingKeys }
