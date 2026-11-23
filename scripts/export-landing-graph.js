#!/usr/bin/env node
'use strict'
/**
 * Exports a real dependency graph for the landing page hero drawing: every component with its
 * shortest depth, scope and licence verdict, every edge, and the findings with their contextual
 * risk (CSR). The drawing is therefore SDSCC's own output for a real lockfile, not decoration.
 *
 *   node scripts/export-landing-graph.js <project-dir> <osv-mirror.json> <out.json>
 */
const fs = require('fs')
const path = require('path')
const { analyzeProject } = require('../src/core/analyze')
const { OsvLocalProvider } = require('../src/core/osv')

const ROOT_KEY = '__root__'

async function main() {
  const [dir, mirror, out] = process.argv.slice(2)
  if (!dir || !mirror || !out) {
    console.error('usage: export-landing-graph <project-dir> <osv-mirror.json> <out.json>')
    process.exit(64)
  }
  const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'))
  const lock = JSON.parse(fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8'))
  const r = await analyzeProject({ pkg, lock, provider: new OsvLocalProvider({ file: mirror }), options: {} })

  const findingsByKey = new Map()
  for (const f of r.findings) {
    const list = findingsByKey.get(f.componentKey) || []
    list.push(f)
    findingsByKey.set(f.componentKey, list)
  }

  const nodes = [{ id: ROOT_KEY, name: pkg.name, version: pkg.version, depth: 0, scope: 'root', direct: false }]
  for (const n of r.graph.nodes.values()) {
    const m = r.metrics.perNode.get(n.key) || {}
    const lic = r.licenses.get(n.key) || {}
    const fs_ = (findingsByKey.get(n.key) || []).sort((a, b) => b.riskScore - a.riskScore)
    const top = fs_[0]
    nodes.push({
      id: n.key,
      name: n.name,
      version: n.version || null,
      depth: Number.isFinite(m.depth) ? m.depth : null,
      scope: n.scope,
      direct: !!n.isDirect,
      unresolved: !!n.unresolved,
      paths: m.pathCount != null ? m.pathCount.toString() : null,
      license: lic.expression || null,
      licenseVerdict: lic.verdict || null,
      findings: fs_.length,
      cvss: top ? top.cvssScore : null,
      csr: top ? top.riskScore : null,
      band: top ? top.riskLevel : null,
      advisory: top ? top.vulnerabilityId : null
    })
  }
  const edges = r.graph.edges.map(e => ({ from: e.from, to: e.to, type: e.type }))
  const summary = {
    project: `${pkg.name}@${pkg.version}`,
    components: r.report.dependencies.total,
    direct: r.report.dependencies.direct,
    findings: r.report.vulnerabilities.total,
    riskIndex: r.report.risk.projectRiskIndex,
    riskLevel: r.report.risk.projectRiskLevel,
    verdict: r.report.compliance.status,
    advisoryData: 'GitHub Advisory Database, 14 Nov 2026'
  }
  fs.writeFileSync(out, JSON.stringify({ summary, nodes, edges }) + '\n')
  console.log(`wrote ${nodes.length} nodes, ${edges.length} edges to ${out}`, JSON.stringify(summary))
}

main().catch(e => { console.error(e); process.exit(1) })
