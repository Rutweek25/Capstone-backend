'use strict'
/**
 * SDSCC v2 — CycloneDX 1.6 SBOM generation, canonicalisation and signing.
 *
 * Fixes over v1: every component has a bom-ref (its purl) and a purl; the dependency graph
 * points from a component to what it depends on (v1 emitted child -> parent, i.e. inverted,
 * and referenced bom-refs that did not exist); lockfile SRI integrity is exported as a
 * SHA-512/SHA-1 hash; licences are SPDX expressions; dev-only components are scoped
 * "excluded". Integrity uses an enveloped JSON Signature Format (JSF) Ed25519 signature over
 * the RFC 8785 (JCS) canonical form, so tampering is detectable even by someone who can edit
 * both the file and the stored digest.
 */
const crypto = require('crypto')
const { ROOT_KEY, npmPurl } = require('./lockfileGraph')

const TOOL = { name: 'sdscc', version: '2.0.0' }

/** RFC 8785 JSON Canonicalization Scheme (keys sorted by UTF-16 code units, ES6 number format). */
function jcs(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('JCS: non-finite number')
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return '[' + value.map(v => (v === undefined ? 'null' : jcs(v))).join(',') + ']'
  const keys = Object.keys(value).filter(k => value[k] !== undefined).sort()
  return '{' + keys.map(k => JSON.stringify(k) + ':' + jcs(value[k])).join(',') + '}'
}

/** Convert an npm SRI string ("sha512-<base64>") to CycloneDX hashes. */
function sriToHashes(sri) {
  if (!sri || typeof sri !== 'string') return []
  const out = []
  for (const part of sri.trim().split(/\s+/)) {
    const m = /^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)$/.exec(part)
    if (!m) continue
    const alg = { sha512: 'SHA-512', sha384: 'SHA-384', sha256: 'SHA-256', sha1: 'SHA-1' }[m[1]]
    out.push({ alg, content: Buffer.from(m[2], 'base64').toString('hex') })
  }
  return out
}

function splitScope(name) {
  if (name && name.startsWith('@') && name.includes('/')) {
    const i = name.indexOf('/')
    return { group: name.slice(0, i), name: name.slice(i + 1) }
  }
  return { group: undefined, name }
}

/** Deterministic UUID (v5-style, SHA-1 based) so identical inputs yield identical serial numbers. */
function uuidFrom(text) {
  const h = crypto.createHash('sha1').update(text).digest()
  h[6] = (h[6] & 0x0f) | 0x50
  h[8] = (h[8] & 0x3f) | 0x80
  const x = h.subarray(0, 16).toString('hex')
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}`
}

const cdxScope = s => (s === 'dev' || s === 'devOptional' ? 'excluded' : s === 'optional' ? 'optional' : 'required')

/**
 * Build a CycloneDX 1.6 BOM.
 * @param {object} graph buildGraph() result
 * @param {object} opts {licenses: Map(key -> analyzeLicense result), metrics: Map(key -> metrics), timestamp, deterministic}
 */
function buildCycloneDX(graph, opts = {}) {
  const licenses = opts.licenses || new Map()
  const metrics = opts.metrics || new Map()
  const rootRef = npmPurl(graph.root.name, graph.root.version) || 'urn:sdscc:root'
  const comps = [...graph.nodes.values()].filter(n => !n.unresolved).sort((a, b) => a.key.localeCompare(b.key))
  const refOf = new Map([[ROOT_KEY, rootRef]])
  for (const n of comps) refOf.set(n.key, n.purl)

  const licenseEntry = (lic, raw) => {
    if (lic && lic.expression && !lic.expression.startsWith('LicenseRef-')) {
      return lic.licenseIds.length === 1 && lic.expression === lic.licenseIds[0] ? [{ license: { id: lic.expression } }] : [{ expression: lic.expression }]
    }
    if (raw) return [{ license: { name: String(typeof raw === 'object' ? JSON.stringify(raw) : raw).slice(0, 200) } }]
    return undefined
  }

  const components = comps.map(n => {
    const { group, name } = splitScope(n.name)
    const lic = licenses.get(n.key)
    const m = metrics.get(n.key)
    const props = [
      { name: 'cdx:npm:package:path', value: n.locations[0] || '' },
      { name: 'sdscc:scope', value: n.scope }
    ]
    if (n.scope === 'dev' || n.scope === 'devOptional') props.push({ name: 'cdx:npm:package:development', value: 'true' })
    if (m && m.depth != null) props.push({ name: 'sdscc:depth', value: String(m.depth) })
    if (m && m.pathCount != null) props.push({ name: 'sdscc:rootPaths', value: m.pathCount.toString() })
    if (n.hasInstallScript) props.push({ name: 'sdscc:hasInstallScript', value: 'true' })
    const c = {
      type: 'library', 'bom-ref': n.purl, publisher: n.publisher || undefined, group, name, version: n.version || undefined,
      scope: cdxScope(n.scope), hashes: sriToHashes(n.integrity), licenses: licenseEntry(lic, n.license),
      purl: n.purl,
      externalReferences: n.resolved && /^https?:/.test(n.resolved) ? [{ type: 'distribution', url: n.resolved }] : undefined,
      properties: props
    }
    if (!c.hashes.length) delete c.hashes
    return c
  })

  const depsOf = new Map([[rootRef, new Set()]])
  for (const n of comps) depsOf.set(n.purl, new Set())
  for (const e of graph.edges) {
    const a = refOf.get(e.from); const b = refOf.get(e.to)
    if (a && b && a !== b) depsOf.get(a).add(b)
  }
  const dependencies = [...depsOf.entries()].sort((x, y) => x[0].localeCompare(y[0]))
    .map(([ref, set]) => ({ ref, dependsOn: [...set].sort() }))

  const rootLic = graph.root.license ? licenses.get(ROOT_KEY) : null
  const body = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: opts.timestamp || new Date().toISOString(),
      lifecycles: [{ phase: graph.lockfileVersion ? 'pre-build' : 'design' }],
      tools: { components: [{ type: 'application', name: TOOL.name, version: TOOL.version }] },
      authors: [{ name: opts.author || 'SDSCC automated SBOM generator' }],
      component: {
        type: 'application', 'bom-ref': rootRef, ...splitScope(graph.root.name), version: graph.root.version || undefined,
        purl: npmPurl(graph.root.name, graph.root.version) || undefined,
        licenses: rootLic ? licenseEntry(rootLic, graph.root.license) : (graph.root.license ? [{ license: { name: String(graph.root.license) } }] : undefined)
      },
      properties: [{ name: 'sdscc:lockfileVersion', value: String(graph.lockfileVersion ?? 'none') }]
    },
    components,
    dependencies
  }
  body.serialNumber = 'urn:uuid:' + (opts.deterministic === false ? crypto.randomUUID() : uuidFrom(jcs({ ...body, metadata: { ...body.metadata, timestamp: undefined } })))
  return stripUndefined(body)
}

function stripUndefined(o) {
  if (Array.isArray(o)) return o.map(stripUndefined)
  if (o && typeof o === 'object') {
    const r = {}
    for (const [k, v] of Object.entries(o)) if (v !== undefined) r[k] = stripUndefined(v)
    return r
  }
  return o
}

// ---------------------------------------------------------------------------------------------
// Integrity: JCS digest and JSF Ed25519 enveloped signature

const b64u = buf => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const fromB64u = s => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64')

function digest(bom) {
  const { signature, ...rest } = bom
  return crypto.createHash('sha256').update(jcs(rest), 'utf8').digest('hex')
}

function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
  return { publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }), privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) }
}

function sign(bom, privateKeyPem) {
  const priv = crypto.createPrivateKey(privateKeyPem)
  const pubJwk = crypto.createPublicKey(priv).export({ format: 'jwk' })
  const { signature: _drop, ...unsigned } = bom
  const signer = { algorithm: 'Ed25519', publicKey: { kty: 'OKP', crv: 'Ed25519', x: pubJwk.x } }
  const toSign = jcs({ ...unsigned, signature: signer })
  const value = crypto.sign(null, Buffer.from(toSign, 'utf8'), priv)
  return { ...unsigned, signature: { ...signer, value: b64u(value) } }
}

/**
 * Verify an enveloped JSF signature. If `trustedPublicKeyPem` is supplied the embedded key must
 * match it (otherwise an attacker could re-sign with their own key).
 */
function verify(bom, trustedPublicKeyPem = null) {
  const sig = bom && bom.signature
  if (!sig || sig.algorithm !== 'Ed25519' || !sig.value || !sig.publicKey) return { valid: false, reason: 'missing or unsupported signature' }
  const { value, ...signer } = sig
  const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: sig.publicKey.x }, format: 'jwk' })
  if (trustedPublicKeyPem) {
    const trusted = crypto.createPublicKey(trustedPublicKeyPem).export({ format: 'jwk' })
    if (trusted.x !== sig.publicKey.x) return { valid: false, reason: 'signature key is not the trusted SDSCC key' }
  }
  const { signature: _s, ...unsigned } = bom
  const ok = crypto.verify(null, Buffer.from(jcs({ ...unsigned, signature: signer }), 'utf8'), pub, fromB64u(value))
  return { valid: ok, reason: ok ? 'signature verified' : 'signature mismatch (content modified)' }
}

module.exports = { buildCycloneDX, jcs, digest, sign, verify, generateKeyPair, sriToHashes, uuidFrom, cdxScope, TOOL }
