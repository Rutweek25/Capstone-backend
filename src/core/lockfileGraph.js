'use strict'
/**
 * SDSCC v2 — npm lockfile to dependency-graph construction.
 *
 * Supports package-lock.json lockfileVersion 1 (legacy nested "dependencies" tree with
 * "requires" maps), 2 and 3 (flat "packages" map keyed by install location).
 *
 * Every declared dependency edge is bound to the installed instance that Node.js would load,
 * using the module-resolution walk of the Node.js runtime (NODE_MODULES_PATHS): starting at
 * the requiring package's folder, try <dir>/node_modules/<name> and move one directory up,
 * skipping directories that are themselves named "node_modules". This is what makes hoisted
 * (flattened) and nested installs resolve correctly.
 *
 * Physical install locations are collapsed into logical components identified by
 * (name, version); the result is the component graph G = (V, E) used by every later stage.
 */

const ROOT_KEY = '__root__'

const SCOPE_ORDER = ['prod', 'peer', 'optional', 'devOptional', 'dev']

function hasOwn(o, k) { return Object.prototype.hasOwnProperty.call(o, k) }

/** Folder (install) name of a lockfile location: 'node_modules/a/node_modules/@s/b' -> '@s/b'. */
function folderNameFromLocation(loc) {
  const marker = 'node_modules/'
  const idx = loc.lastIndexOf(marker)
  if (idx === -1) return loc.split('/').pop()
  return loc.slice(idx + marker.length)
}

/** Directories searched by Node.js when code at `loc` requires a bare specifier. */
function * resolutionDirs(loc) {
  const parts = loc === '' ? [] : loc.split('/')
  for (let i = parts.length; i >= 0; i--) {
    if (i > 0 && parts[i - 1] === 'node_modules') continue
    yield parts.slice(0, i).join('/')
  }
}

/** Resolve dependency `depName` required from location `fromLoc`; returns a location or null. */
function resolveLocation(packages, fromLoc, depName) {
  for (const dir of resolutionDirs(fromLoc)) {
    const cand = (dir ? dir + '/' : '') + 'node_modules/' + depName
    if (hasOwn(packages, cand)) return cand
  }
  return null
}

/** Follow workspace / file: symlinks recorded as {link:true, resolved:'packages/x'}. */
function followLink(packages, loc) {
  const seen = new Set()
  let cur = loc
  while (cur !== null && packages[cur] && packages[cur].link && typeof packages[cur].resolved === 'string') {
    if (seen.has(cur)) break
    seen.add(cur)
    const target = packages[cur].resolved.replace(/^file:/, '').replace(/\\/g, '/').replace(/^\.\//, '')
    if (!hasOwn(packages, target)) return { loc: cur, linkTarget: target, dangling: true }
    cur = target
  }
  return { loc: cur, linkTarget: null, dangling: false }
}

/** Parse npm alias versions used by lockfile v1: "npm:string-width@4.2.3". */
function parseAliasVersion(version) {
  if (typeof version !== 'string' || !version.startsWith('npm:')) return null
  const body = version.slice(4)
  const at = body.lastIndexOf('@')
  if (at <= 0) return { name: body, version: null }
  return { name: body.slice(0, at), version: body.slice(at + 1) }
}

/** Convert a lockfile v1 nested tree into a v2-style location map. */
function v1ToPackages(lock, rootPkg) {
  const packages = {
    '': {
      name: rootPkg.name, version: rootPkg.version,
      dependencies: rootPkg.dependencies || {}, devDependencies: rootPkg.devDependencies || {},
      optionalDependencies: rootPkg.optionalDependencies || {}, peerDependencies: rootPkg.peerDependencies || {},
      license: rootPkg.license
    }
  }
  const walk = (deps, parentLoc) => {
    for (const [folder, info] of Object.entries(deps || {})) {
      if (!info || typeof info !== 'object') continue
      const loc = (parentLoc ? parentLoc + '/' : '') + 'node_modules/' + folder
      const alias = parseAliasVersion(info.version)
      packages[loc] = {
        name: alias ? alias.name : undefined,
        version: alias ? alias.version : info.version,
        resolved: info.resolved, integrity: info.integrity,
        dependencies: (info.requires && typeof info.requires === 'object') ? info.requires : {},
        dev: !!info.dev, optional: !!info.optional, inBundle: !!info.bundled
      }
      if (info.dependencies) walk(info.dependencies, loc)
    }
  }
  walk(lock.dependencies, '')
  return packages
}

/**
 * purl for an npm package (https://github.com/package-url/purl-spec): the scope is the
 * namespace and its "@" is percent-encoded.
 */
function npmPurl(name, version) {
  if (!name) return null
  const enc = s => encodeURIComponent(s).replace(/%2B/gi, '%2B')
  let ns = ''
  let base = name
  if (name.startsWith('@') && name.includes('/')) {
    const i = name.indexOf('/')
    ns = enc(name.slice(0, i)) + '/'
    base = name.slice(i + 1)
  }
  return `pkg:npm/${ns}${enc(base)}` + (version ? '@' + enc(version) : '')
}

function componentKey(name, version) { return `${name}@${version == null ? '' : version}` }

function instanceScope(meta) {
  if (meta.dev) return 'dev'
  if (meta.optional) return 'optional'
  if (meta.devOptional) return 'devOptional'
  if (meta.peer) return 'peer'
  return 'prod'
}

function flagsToScope(f) {
  if (f.dev) return 'dev'
  if (f.optional) return 'optional'
  if (f.devOptional) return 'devOptional'
  if (f.peer) return 'peer'
  return 'prod'
}

/**
 * Derive dependency scopes from the graph itself (equivalent of npm's calcDepFlags):
 * a flag holds for a component when it holds on every path from the root, e.g. "dev" means
 * every path crosses a devDependencies edge. Flags start true and are monotonically cleared,
 * so the worklist reaches a fixpoint in O(|E|) flag updates.
 */
function deriveScopes(ids, edges, rootId = ROOT_KEY) {
  const out = new Map()
  for (const e of edges) {
    if (!out.has(e.from)) out.set(e.from, [])
    out.get(e.from).push(e)
  }
  const flags = new Map()
  for (const k of ids) flags.set(k, { dev: true, optional: true, devOptional: true, peer: true, reached: false })
  flags.set(rootId, { dev: false, optional: false, devOptional: false, peer: false, reached: true })
  const queue = [rootId]
  const queued = new Set(queue)
  while (queue.length) {
    const u = queue.shift()
    queued.delete(u)
    const fu = flags.get(u)
    for (const e of out.get(u) || []) {
      const fv = flags.get(e.to)
      if (!fv) continue
      const eDev = e.type === 'dev'
      const eOpt = e.type === 'optional' || e.type === 'peerOptional'
      const ePeer = e.type === 'peer' || e.type === 'peerOptional'
      const pDev = fu.dev || eDev
      const pOpt = fu.optional || eOpt
      const pDevOpt = fu.devOptional || fu.dev || fu.optional || eDev || eOpt
      const pPeer = fu.peer || ePeer
      let changed = !fv.reached
      fv.reached = true
      if (fv.dev && !pDev) { fv.dev = false; changed = true }
      if (fv.optional && !pOpt) { fv.optional = false; changed = true }
      if (fv.devOptional && !pDevOpt) { fv.devOptional = false; changed = true }
      if (fv.peer && !pPeer) { fv.peer = false; changed = true }
      if (changed && !queued.has(e.to)) { queue.push(e.to); queued.add(e.to) }
    }
  }
  return flags
}

function leastRestrictive(a, b) {
  if (!a) return b
  if (!b) return a
  return SCOPE_ORDER.indexOf(a) <= SCOPE_ORDER.indexOf(b) ? a : b
}

function isWorkspaceLocation(loc) {
  return loc !== '' && !loc.startsWith('node_modules/') && !loc.includes('/node_modules/')
}

/**
 * Build the component graph.
 * @param {object|null} lock parsed package-lock.json (may be null)
 * @param {object} rootPkg parsed root package.json
 * @returns {{lockfileVersion:number|null, root:object, nodes:Map, edges:Array, missing:Array, warnings:string[], locations:object}}
 */
function buildGraph(lock, rootPkg = {}) {
  const warnings = []
  let packages
  let legacy = false
  let lockfileVersion = null
  if (lock && typeof lock === 'object') {
    lockfileVersion = lock.lockfileVersion || 1
    if (lockfileVersion >= 2 && lock.packages && typeof lock.packages === 'object') {
      packages = lock.packages
    } else if (lock.dependencies && typeof lock.dependencies === 'object') {
      packages = v1ToPackages(lock, rootPkg)
      legacy = true
    } else {
      packages = { '': {} }
      warnings.push('Lockfile contains no package entries')
    }
  } else {
    packages = { '': {} }
    warnings.push('No lockfile: only declared direct dependencies can be inventoried (versions unresolved)')
  }

  const nodes = new Map()
  const locToKey = new Map()
  const root = {
    key: ROOT_KEY,
    name: rootPkg.name || (packages[''] && packages[''].name) || 'application',
    version: rootPkg.version || (packages[''] && packages[''].version) || null,
    license: rootPkg.license || (packages[''] && packages[''].license) || null
  }
  locToKey.set('', ROOT_KEY)

  // 1) one logical node per (name, version), aggregating all physical instances
  for (const [loc, meta] of Object.entries(packages)) {
    if (loc === '' || !meta || typeof meta !== 'object') continue
    if (meta.link) continue // symlink placeholder; its target location carries the metadata
    const folder = folderNameFromLocation(loc)
    const name = meta.name || folder
    const version = meta.version != null ? String(meta.version) : null
    const key = componentKey(name, version)
    locToKey.set(loc, key)
    let n = nodes.get(key)
    if (!n) {
      n = {
        key, name, version, purl: npmPurl(name, version),
        locations: [], scope: null, flags: { dev: true, optional: true, devOptional: true, peer: true },
        integrity: meta.integrity || null, resolved: meta.resolved || null,
        license: meta.license !== undefined ? meta.license : (meta.licenses !== undefined ? meta.licenses : null),
        isWorkspace: isWorkspaceLocation(loc), inBundle: !!meta.inBundle, aliasOf: meta.name && meta.name !== folder ? folder : null,
        hasInstallScript: !!meta.hasInstallScript, deprecated: meta.deprecated || null
      }
      nodes.set(key, n)
    }
    n.locations.push(loc)
    n.scope = leastRestrictive(n.scope, instanceScope(meta))
    for (const f of ['dev', 'optional', 'devOptional', 'peer']) n.flags[f] = n.flags[f] && !!meta[f]
    if (!n.integrity && meta.integrity) n.integrity = meta.integrity
    if (n.license == null && meta.license != null) n.license = meta.license
  }

  // 2) edges: bind each declared dependency to the resolved instance
  const edges = []
  const locEdges = [] // physical (location-level) edges, used for scope derivation
  const missing = []
  const edgeSeen = new Set()

  const addEdge = (fromLoc, fromKey, depName, spec, type) => {
    let toLoc = resolveLocation(packages, fromLoc, depName)
    let toKey = null
    if (toLoc !== null) {
      const fl = followLink(packages, toLoc)
      if (fl.dangling) { warnings.push(`Dangling link ${toLoc} -> ${fl.linkTarget}`); toLoc = null } else {
        toLoc = fl.loc
        toKey = locToKey.get(toLoc) || null
      }
    }
    if (!toKey) {
      const optionalEdge = type === 'optional' || type === 'peerOptional'
      missing.push({ from: fromKey, fromLoc, name: depName, spec, type, optional: optionalEdge })
      return
    }
    // lockfile v1 "requires" maps do not record dependency kinds; like npm, classify an edge as
    // optional when the required instance is flagged optional but the requiring one is not
    if (legacy && type === 'prod' && fromLoc !== '' && packages[toLoc] && packages[toLoc].optional && !packages[fromLoc].optional) type = 'optional'
    locEdges.push({ from: fromLoc, to: toLoc, type })
    const sig = `${fromKey}\u0000${toKey}\u0000${type}`
    if (edgeSeen.has(sig)) return
    edgeSeen.add(sig)
    edges.push({ from: fromKey, to: toKey, name: depName, spec: spec == null ? null : String(spec), type, fromLoc, toLoc })
  }

  // Declared dependencies of one package, with npm/arborist precedence: sections are read in the
  // order peer, peerOptional, prod, optional, dev and a later section overrides an earlier one
  // (so optionalDependencies override dependencies, as documented by npm).
  const declaredDeps = (meta, withDev) => {
    const out = new Map()
    const peerMeta = meta.peerDependenciesMeta || {}
    for (const [dep, spec] of Object.entries(meta.peerDependencies || {})) {
      out.set(dep, { spec, type: (peerMeta[dep] && peerMeta[dep].optional) ? 'peerOptional' : 'peer' })
    }
    for (const [dep, spec] of Object.entries(meta.dependencies || {})) out.set(dep, { spec, type: 'prod' })
    for (const [dep, spec] of Object.entries(meta.optionalDependencies || {})) out.set(dep, { spec, type: 'optional' })
    if (withDev) for (const [dep, spec] of Object.entries(meta.devDependencies || {})) out.set(dep, { spec, type: 'dev' })
    return out
  }

  // root edges are taken from the root manifest (package.json wins over the lockfile root entry)
  const rootEntry = packages[''] || {}
  const rootSource = Object.keys(rootPkg || {}).length ? rootPkg : rootEntry
  // npm workspaces: the root owns every workspace package (arborist edge type "workspace");
  // a root dependency that names a workspace is represented by the workspace edge (as in npm)
  const hasWorkspaces = !!(rootSource.workspaces || rootEntry.workspaces)
  const workspaceNames = new Set()
  if (hasWorkspaces) {
    for (const [loc, meta] of Object.entries(packages)) {
      if (loc !== '' && meta && !meta.link && isWorkspaceLocation(loc)) workspaceNames.add(meta.name || folderNameFromLocation(loc))
    }
  }
  for (const [dep, { spec, type }] of declaredDeps(rootSource, true)) {
    if (workspaceNames.has(dep)) continue
    addEdge('', ROOT_KEY, dep, spec, type)
  }

  if (hasWorkspaces) {
    const linkedFromRoot = new Set(edges.filter(e => e.from === ROOT_KEY).map(e => e.to))
    for (const [loc, meta] of Object.entries(packages)) {
      if (loc === '' || !meta || meta.link || !isWorkspaceLocation(loc)) continue
      const key = locToKey.get(loc)
      if (!key || linkedFromRoot.has(key)) continue
      edges.push({ from: ROOT_KEY, to: key, name: nodes.get(key).name, spec: 'workspace:' + loc, type: 'workspace', fromLoc: '', toLoc: loc })
      locEdges.push({ from: '', to: loc, type: 'workspace' })
      edgeSeen.add(`${ROOT_KEY}\u0000${key}\u0000workspace`)
    }
  }

  for (const [loc, meta] of Object.entries(packages)) {
    if (loc === '' || !meta || meta.link) continue
    const fromKey = locToKey.get(loc)
    for (const [dep, { spec, type }] of declaredDeps(meta, isWorkspaceLocation(loc))) addEdge(loc, fromKey, dep, spec, type)
  }

  // 3) direct-dependency bookkeeping
  const directSpecs = new Map()
  for (const e of edges) {
    if (e.from !== ROOT_KEY) continue
    const n = nodes.get(e.to)
    if (!n) continue
    n.isDirect = true
    if (!directSpecs.has(e.to)) directSpecs.set(e.to, [])
    directSpecs.get(e.to).push({ spec: e.spec, type: e.type })
  }
  // declared direct dependencies that are absent from the lockfile become unresolved components
  for (const m of missing) {
    if (m.from !== ROOT_KEY) continue
    const key = componentKey(m.name, null)
    if (!nodes.has(key)) {
      nodes.set(key, {
        key, name: m.name, version: null, purl: npmPurl(m.name, null), locations: [], scope: m.type === 'dev' ? 'dev' : 'prod',
        flags: {}, integrity: null, resolved: null, license: null, isWorkspace: false, inBundle: false, unresolved: true, isDirect: true
      })
    }
    directSpecs.set(key, [{ spec: m.spec, type: m.type }])
  }
  // 4) scopes: derived on the physical install graph (as npm's calcDepFlags does), then merged
  //    per component with "least restrictive wins"; lockfile-recorded flags are kept for audit
  const derived = deriveScopes([...locToKey.keys()], locEdges, '')
  for (const n of nodes.values()) {
    n.isDirect = !!n.isDirect
    n.directDeclarations = directSpecs.get(n.key) || []
    n.lockfileScope = n.scope || null
    let scope = null
    let reached = false
    for (const loc of n.locations) {
      const f = derived.get(loc)
      if (f && f.reached) { reached = true; scope = leastRestrictive(scope, flagsToScope(f)) }
    }
    n.reachable = reached || !!n.unresolved
    n.scope = reached ? scope : (n.scope || 'prod')
  }

  return { lockfileVersion, root, nodes, edges, missing, warnings, packageCount: Object.keys(packages).length - 1 }
}

module.exports = {
  ROOT_KEY, SCOPE_ORDER, buildGraph, deriveScopes, flagsToScope, resolveLocation, resolutionDirs, folderNameFromLocation,
  npmPurl, componentKey, v1ToPackages, parseAliasVersion, followLink
}
