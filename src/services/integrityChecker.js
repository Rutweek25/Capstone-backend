'use strict'
const fs = require('fs')
const crypto = require('crypto')
const { verify, digest } = require('../core/sbom')

/** SHA-256 of a file's bytes (v1 behaviour, kept). */
function computeSha256(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex')
}

/** v2: canonical (JCS) digest and enveloped Ed25519 signature verification of a CycloneDX BOM. */
function verifyBomFile(filePath, trustedPublicKeyPem) {
  const bom = JSON.parse(fs.readFileSync(filePath, 'utf8'))
  return { ...verify(bom, trustedPublicKeyPem), canonicalSha256: digest(bom) }
}

module.exports = { computeSha256, verifyBomFile }
