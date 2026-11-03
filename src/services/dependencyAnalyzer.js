'use strict'
/**
 * Dependency analyzer (SDSCC v2).
 *
 * v1 derived package names from lockfile paths with a split that returned "node_modules" for
 * every hoisted package, looked children up only one level deep (so hoisted children became
 * "<name>@UNKNOWN" phantoms), split "name@version" ids on "@" (destroying scoped names),
 * built lockfile-v1 edges from folder nesting instead of "requires", and enumerated every
 * root-to-node path with a BFS that has no visited set (exponential on DAGs, non-terminating
 * on cycles). The core engine fixes all of these; this module adapts its output to the
 * persisted Dependency documents and keeps the v1 response shape for the existing UI.
 */
const fs = require('fs')
const { buildGraph, ROOT_KEY } = require('../core/lockfileGraph')
const { computeMetrics } = require('../core/graphMetrics')

function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')) }

const SECTION_OF = { prod: 'dependencies', dev: 'devDependencies', optional: 'optionalDependencies', peer: 'peerDependencies', peerOptional: 'peerDependencies', workspace: 'workspaces' }

/**
 * @returns {Promise<{ecosystem, totalDependencies, directDependencies, transitiveDependencies, dependencies, lockfileVersion, graphSummary, warnings}>}
 */
async function analyze(projectRoot, packageJsonPath, packageLockPath) {
  const pkg = readJson(packageJsonPath)
  let lock = null
  if (packageLockPath && fs.existsSync(packageLockPath)) {
    try { lock = readJson(packageLockPath) } catch (e) { throw new Error('Invalid package-lock.json') }
  }
  const graph = buildGraph(lock, pkg)
  const metrics = computeMetrics(graph, { maxExamplePaths: 3 })

  const incoming = new Map()
  for (const e of graph.edges) {
    if (!incoming.has(e.to)) incoming.set(e.to, [])
    incoming.get(e.to).push(e)
  }

  const dependencies = []
  for (const n of graph.nodes.values()) {
    const m = metrics.perNode.get(n.key) || { examplePaths: [], introducers: [], pathCount: 0n }
    const declared = n.directDeclarations[0]
    const inEdges = incoming.get(n.key) || []
    dependencies.push({
      name: n.name,
      requestedVersion: declared ? (declared.spec == null ? null : String(declared.spec)) : (inEdges[0] ? inEdges[0].spec : null),
      resolvedVersion: n.version,
      type: n.isDirect ? 'direct' : 'transitive',
      dependencySection: declared ? SECTION_OF[declared.type] || 'dependencies' : null,
      isOptional: n.scope === 'optional' || n.scope === 'devOptional',
      isDevDependency: n.scope === 'dev' || n.scope === 'devOptional',
      parents: [...new Set(inEdges.map(e => (e.from === ROOT_KEY ? 'Application' : e.from)))],
      paths: m.examplePaths.map(p => p.map(k => (k === ROOT_KEY ? 'Application' : k))),
      // ---- v2 fields
      componentKey: n.key,
      purl: n.purl,
      scope: n.scope,
      lockfileScope: n.lockfileScope || null,
      depth: m.depth,
      pathCount: m.pathCount.toString(),
      log10Paths: m.log10Paths,
      introducers: m.introducers,
      inCycle: !!m.inCycle,
      integrity: n.integrity,
      resolved: n.resolved,
      licenseRaw: n.license === undefined ? null : n.license,
      locations: n.locations.slice(0, 20),
      hasInstallScript: !!n.hasInstallScript,
      unresolved: !!n.unresolved,
      parentEdges: inEdges.map(e => ({ from: e.from, spec: e.spec, type: e.type }))
    })
  }
  dependencies.sort((a, b) => a.componentKey.localeCompare(b.componentKey))
  const directCount = dependencies.filter(d => d.type === 'direct').length
  return {
    ecosystem: 'npm',
    totalDependencies: dependencies.length,
    directDependencies: directCount,
    transitiveDependencies: dependencies.length - directCount,
    dependencies,
    lockfileVersion: graph.lockfileVersion,
    graphSummary: { ...metrics.summary, edges: graph.edges.length, missingEdges: graph.missing.length },
    warnings: graph.warnings
  }
}

/** Map an analyzer entry to a Dependency document (shared by the controller and the pipeline). */
function toDependencyDoc(projectId, d) {
  return {
    projectId, name: d.name, requestedVersion: d.requestedVersion, resolvedVersion: d.resolvedVersion, type: d.type,
    dependencySection: d.dependencySection, parentNames: d.parents || [], paths: d.paths || [],
    isOptional: !!d.isOptional, isDevDependency: !!d.isDevDependency,
    componentKey: d.componentKey, purl: d.purl, scope: d.scope, lockfileScope: d.lockfileScope, depth: d.depth,
    pathCount: d.pathCount, log10Paths: d.log10Paths, introducers: d.introducers, inCycle: d.inCycle,
    integrity: d.integrity, resolved: d.resolved, licenseRaw: d.licenseRaw, locations: d.locations,
    hasInstallScript: d.hasInstallScript, unresolved: d.unresolved, parentEdges: d.parentEdges
  }
}

module.exports = { analyze, toDependencyDoc }
