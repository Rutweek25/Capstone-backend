'use strict'
/**
 * SBOM generator (SDSCC v2): CycloneDX 1.6, signed with Ed25519 (JSF over RFC 8785 JCS).
 *
 * v1 emitted CycloneDX 1.4 with purl:null for every component, no bom-ref, a dependency graph
 * pointing from each package to its *parents* (inverted) that referenced non-existent
 * bom-refs, failed the official schema (missing BOM "version", null values), extracted the
 * uploaded ZIP into backend/temp on every call without deleting it, and the pipeline never
 * persisted an SBOM record (quality 0 -> spurious policy FAIL).
 */
const path = require('path')
const fs = require('fs')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const License = require('../models/License')
const SBOM = require('../models/SBOM')
const { buildCycloneDX, sign, verify, digest } = require('../core/sbom')
const { assessQuality } = require('../core/sbomQuality')
const { validateBom } = require('../core/schemaValidator')
const { graphFromDependencies, metricsFromDependencies, signingKeys, keyOfDep } = require('./coreAdapter')

const OUT_DIR = path.join(__dirname, '../../generated-sboms')

// A stored identifier may be one SPDX id, a list of ids, or (older records) a whole expression;
// only bare ids may go into a CycloneDX license.id (expressions use license.expression)
function spdxIds(v) {
  const list = Array.isArray(v) ? v : (v ? [v] : [])
  return list.filter(x => typeof x === 'string' && /^[A-Za-z0-9.+-]+$/.test(x))
}

async function generateSBOM(projectId, options = {}) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')
  if (project.dependencyAnalysisStatus !== 'COMPLETED') throw new Error('Dependency analysis must be completed before SBOM generation')

  const [deps, licenses] = await Promise.all([Dependency.find({ projectId }).lean(), License.find({ projectId }).lean()])
  const graph = graphFromDependencies(project, deps)
  const metrics = metricsFromDependencies(deps)
  const licMap = new Map(licenses.map(l => [l.componentKey || keyOfDep({ name: l.packageName, resolvedVersion: l.packageVersion }), { expression: l.expression || null, licenseIds: spdxIds(l.spdxIdentifier) }]))

  let bom = buildCycloneDX(graph, { licenses: licMap, metrics, timestamp: options.timestamp })
  const keys = signingKeys()
  bom = sign(bom, keys.privateKeyPem)
  const schema = validateBom(bom)

  await fs.promises.mkdir(OUT_DIR, { recursive: true })
  const filePath = path.join(OUT_DIR, `${projectId}-${Date.now()}.cdx.json`)
  await fs.promises.writeFile(filePath, JSON.stringify(bom, null, 2), 'utf8')
  return { filePath, bom, integrityHash: digest(bom), schemaValid: schema.valid, schemaErrors: schema.errors, publicKeyPem: keys.publicKeyPem }
}

/** Generate, assess and persist (shared by the REST controller and the analysis pipeline). */
async function generateAndStore(projectId, options = {}) {
  const project = await Project.findById(projectId)
  const result = await generateSBOM(projectId, options)
  const quality = assessQuality(result.bom, { schemaValid: result.schemaValid })
  const old = await SBOM.find({ projectId }).lean()
  await SBOM.deleteMany({ projectId })
  for (const o of old) if (o.filePath && o.filePath !== result.filePath) fs.promises.rm(o.filePath, { force: true }).catch(() => {})
  const sbomDoc = await SBOM.create({
    projectId, filePath: result.filePath, format: 'CycloneDX JSON', specVersion: result.bom.specVersion, serialNumber: result.bom.serialNumber,
    componentCount: result.bom.components.length, generatedAt: new Date(), qualityScore: quality.score, ntiaScore: quality.ntiaScore,
    qualityDetails: { ntia: quality.ntia, extended: quality.extended, danglingReferences: quality.danglingReferences, status: quality.status },
    integrityHash: result.integrityHash, integrityStatus: 'VERIFIED', schemaValid: result.schemaValid, signatureAlgorithm: 'Ed25519 (JSF, JCS RFC 8785)',
    publicKey: result.publicKeyPem, generationStatus: 'COMPLETED'
  })
  project.sbomStatus = 'GENERATED'
  project.sbomGeneratedAt = new Date()
  project.sbomQualityScore = quality.score
  project.sbomNtiaScore = quality.ntiaScore
  project.sbomIntegrityStatus = 'VERIFIED'
  project.sbomId = sbomDoc._id
  await project.save()
  return { sbomDoc, quality, bom: result.bom }
}

/** Re-verify the stored SBOM: signature with the trusted server key + canonical digest. */
async function verifyStored(projectId) {
  const sbom = await SBOM.findOne({ projectId }).lean()
  if (!sbom) return { status: 'MISSING' }
  if (!sbom.filePath || !fs.existsSync(sbom.filePath)) return { status: 'MODIFIED', reason: 'SBOM file missing' }
  let bom
  try { bom = JSON.parse(await fs.promises.readFile(sbom.filePath, 'utf8')) } catch (e) { return { status: 'MODIFIED', reason: 'SBOM file is not valid JSON' } }
  const sig = verify(bom, signingKeys().publicKeyPem)
  const currentHash = digest(bom)
  const ok = sig.valid && currentHash === sbom.integrityHash
  return { status: ok ? 'VERIFIED' : 'MODIFIED', algorithm: 'SHA-256 over JCS + Ed25519/JSF', storedHash: sbom.integrityHash, currentHash, signature: sig.reason }
}

module.exports = { generateSBOM, generateAndStore, verifyStored }
