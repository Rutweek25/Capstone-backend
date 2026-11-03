#!/usr/bin/env node
'use strict'
/**
 * SDSCC v2 command-line interface — database-free analysis for CI/CD pipelines.
 *
 *   node scripts/sdscc-cli.js <project-dir> [--out <dir>] [--osv-mirror <file.json>] [--enrich]
 *                             [--sign <ed25519-private.pem>] [--distribution distributed|internal]
 *
 * Writes <out>/sbom.cdx.json, <out>/findings.json, <out>/remediation.json, <out>/report.json and
 * exits with 0 = COMPLIANT, 1 = REVIEW_REQUIRED, 2 = NON_COMPLIANT, 3 = ANALYSIS_INCOMPLETE,
 * so a pipeline can gate merges/releases on the policy verdict. Never executes project code.
 */
const fs = require('fs')
const path = require('path')
const { analyzeProject } = require('../src/core/analyze')
const { OsvHttpProvider, OsvLocalProvider } = require('../src/core/osv')
const { NpmRegistryMetadata } = require('../src/core/registry')

function arg(name, def = null) { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : def }
const flag = name => process.argv.includes(name)

async function main() {
  const dir = process.argv[2]
  if (!dir || dir.startsWith('--')) { console.error('usage: sdscc-cli <project-dir> [--out dir] [--osv-mirror file] [--enrich] [--sign key.pem]'); process.exit(64) }
  const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'))
  const lockPath = path.join(dir, 'package-lock.json')
  const lock = fs.existsSync(lockPath) ? JSON.parse(fs.readFileSync(lockPath, 'utf8')) : null
  const mirror = arg('--osv-mirror')
  const provider = mirror ? new OsvLocalProvider({ file: mirror }) : new OsvHttpProvider({ baseUrl: process.env.OSV_API_URL })
  const signPath = arg('--sign')
  const r = await analyzeProject({
    pkg, lock, provider,
    options: {
      metadataProvider: flag('--enrich') ? new NpmRegistryMetadata({}) : null,
      signingKeyPem: signPath ? fs.readFileSync(signPath, 'utf8') : null,
      distribution: arg('--distribution', 'distributed')
    }
  })
  const out = arg('--out', path.join(dir, 'sdscc-out'))
  fs.mkdirSync(out, { recursive: true })
  fs.writeFileSync(path.join(out, 'sbom.cdx.json'), JSON.stringify(r.bom, null, 2))
  fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(r.findings, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2))
  fs.writeFileSync(path.join(out, 'remediation.json'), JSON.stringify(r.plan, null, 2))
  fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify(r.report, null, 2))
  const s = r.report
  console.log(`${s.project.name}@${s.project.version || '-'}: ${s.dependencies.total} components (${s.dependencies.direct} direct), ` +
    `${s.vulnerabilities.total} findings, project risk ${s.risk.projectRiskIndex} (${s.risk.projectRiskLevel}), ` +
    `SBOM quality ${s.sbom.quality} (schema ${s.sbom.schemaValid ? 'valid' : 'INVALID'}), verdict ${s.compliance.status}`)
  for (const t of r.policy.trace.filter(x => x.verdict !== 'PASS')) console.log(`  ${t.verdict.padEnd(6)} ${t.ruleId} ${t.description || ''} (value ${t.value})`)
  process.exit({ COMPLIANT: 0, REVIEW_REQUIRED: 1, NON_COMPLIANT: 2, ANALYSIS_INCOMPLETE: 3 }[s.compliance.status] ?? 3)
}
main().catch(e => { console.error('sdscc: ' + e.message); process.exit(3) })
