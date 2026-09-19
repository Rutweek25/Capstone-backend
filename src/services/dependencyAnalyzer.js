const fs = require('fs')
const path = require('path')

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

function makeId(name, version) {
  return `${name}@${version || 'UNKNOWN'}`
}

function isScoped(name) {
  return name.startsWith('@')
}

function depNameFromPath(p) {
  // path like node_modules/pkg or node_modules/@scope/pkg
  const parts = p.split('/node_modules/').pop().split('/')
  if (parts[0].startsWith('@') && parts.length >= 2) return parts.slice(0,2).join('/')
  return parts[0]
}

function buildFromPackagesLock(packages) {
  // packages: map of path -> metadata
  const map = new Map()
  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (pkgPath === '') continue // root
    const name = meta.name || depNameFromPath(pkgPath)
    const version = meta.version || null
    const key = makeId(name, version)
    map.set(pkgPath, { path: pkgPath, name, version, dependencies: meta.dependencies || {} })
  }
  return map
}

function buildFromDepsTree(depsTree) {
  // returns nodes map keyed by generated node id, and adjacency via parent->children
  const nodes = new Map()

  function walk(nodeObj, parentPath) {
    for (const [name, info] of Object.entries(nodeObj)) {
      const version = info.version || null
      const id = makeId(name, version)
      if (!nodes.has(id)) nodes.set(id, { name, version, dependencies: Object.keys(info.dependencies || {}) })
      if (info.dependencies) walk(info.dependencies, id)
    }
  }
  walk(depsTree, null)
  return nodes
}

function findPackageEntry(packagesMap, parentPath, depName) {
  // parentPath like '' or 'node_modules/a'
  const candidatePath = parentPath === '' ? `node_modules/${depName}` : `${parentPath}/node_modules/${depName}`
  if (packagesMap.has(candidatePath)) return packagesMap.get(candidatePath)
  // fallback: search for any path that ends with /node_modules/depName
  for (const [p, v] of packagesMap.entries()) {
    if (p.endsWith(`/node_modules/${depName}`) || p.endsWith(`/node_modules/${depName}`)) return v
  }
  return null
}

function uniquePaths(paths) {
  const s = new Set()
  const out = []
  for (const p of paths) {
    const key = p.join('|')
    if (!s.has(key)) { s.add(key); out.push(p) }
  }
  return out
}

async function analyze(projectRoot, packageJsonPath, packageLockPath) {
  // Read package.json
  const pkg = readJson(packageJsonPath)

  const declared = {}
  const sections = ['dependencies','devDependencies','peerDependencies','optionalDependencies']
  for (const s of sections) {
    const obj = pkg[s] || {}
    for (const [name, ver] of Object.entries(obj)) {
      declared[name] = declared[name] || { requestedVersion: ver, sections: new Set() }
      declared[name].sections.add(s)
    }
  }

  let lock = null
  if (packageLockPath && fs.existsSync(packageLockPath)) {
    try { lock = readJson(packageLockPath) } catch (e) { throw new Error('Invalid package-lock.json') }
  }

  const dependencies = []

  if (!lock) {
    // no lockfile: produce direct deps only
    for (const [name, info] of Object.entries(declared)) {
      dependencies.push({
        name,
        requestedVersion: info.requestedVersion,
        resolvedVersion: null,
        type: 'direct',
        dependencySection: Array.from(info.sections)[0] || 'dependencies',
        isOptional: info.sections.has('optionalDependencies') || false,
        isDevDependency: info.sections.has('devDependencies') || false,
        parents: ['Application'],
        paths: [['Application', makeId(name, null)]]
      })
    }

    return {
      ecosystem: 'npm',
      totalDependencies: dependencies.length,
      directDependencies: dependencies.length,
      transitiveDependencies: 0,
      dependencies
    }
  }

  // lockfile present: support modern 'packages' mapping or legacy 'dependencies' tree
  if (lock.packages) {
    const packagesMap = buildFromPackagesLock(lock.packages)

    // map of node id (name@version) to info including paths and parents
    const nodeInfo = new Map()

    // helper to add node
    function addNode(name, version) {
      const id = makeId(name, version)
      if (!nodeInfo.has(id)) nodeInfo.set(id, { name, version, parents: new Set(), children: new Set(), paths: [] })
      return nodeInfo.get(id)
    }

    // Build graph by iterating packagesMap
    for (const [p, meta] of packagesMap.entries()) {
      const parentName = meta.name
      const parentVersion = meta.version
      const parentId = makeId(parentName, parentVersion)
      addNode(parentName, parentVersion)
      for (const [childName, req] of Object.entries(meta.dependencies || {})) {
        const childEntry = findPackageEntry(packagesMap, p, childName)
        const childVersion = childEntry ? childEntry.version : null
        const childIdStr = makeId(childName, childVersion)
        addNode(childName, childVersion)
        // link parent->child
        nodeInfo.get(parentId).children.add(childIdStr)
        nodeInfo.get(childIdStr).parents.add(parentId)
      }
    }

    // Direct dependencies: those declared in package.json
    const directNames = Object.keys(declared)

    // For each direct dependency, find its resolved version by locating package under root node_modules
    const rootPath = ''
    function findRootPackageEntry(depName) {
      return findPackageEntry(packagesMap, rootPath, depName)
    }

    // Build nodes array with paths
    // We will BFS from each direct dependency to build paths
    const rootId = 'Application'

    for (const depName of directNames) {
      const entry = findRootPackageEntry(depName)
      const resolved = entry ? entry.version : null
      const depId = makeId(depName, resolved)
      if (!nodeInfo.has(depId)) addNode(depName, resolved)
      nodeInfo.get(depId).parents.add(rootId)
      nodeInfo.get(rootId) || nodeInfo.set(rootId, { name: 'Application', version: null, parents: new Set(), children: new Set(), paths: [] })
      nodeInfo.get(rootId).children.add(depId)
    }

    // Now compute paths: BFS from root through nodeInfo
    function computePaths() {
      const nodes = Array.from(nodeInfo.keys())
      for (const start of nodes) nodeInfo.get(start).paths = []
      const queue = [[rootId, [rootId]]]
      const visited = new Set()
      while (queue.length) {
        const [current, pathArr] = queue.shift()
        const cur = nodeInfo.get(current)
        if (!cur) continue
        for (const child of cur.children) {
          const childNode = nodeInfo.get(child)
          if (!childNode) continue
          const newPath = [...pathArr, child]
          childNode.paths.push(newPath.map(id => (id === rootId ? 'Application' : id)))
          queue.push([child, newPath])
        }
      }
    }

    computePaths()

    // Build dependency result array
    for (const [id, info] of nodeInfo.entries()) {
      if (id === 'Application') continue
      const [name, version] = id.split('@')
      const isDirect = info.parents.has(rootId)
      const declaredInfo = declared[name]
      dependencies.push({
        name,
        requestedVersion: declaredInfo ? declaredInfo.requestedVersion : null,
        resolvedVersion: info.version || null,
        type: isDirect ? 'direct' : 'transitive',
        dependencySection: declaredInfo ? Array.from(declaredInfo.sections)[0] : null,
        isOptional: declaredInfo ? declaredInfo.sections.has('optionalDependencies') : false,
        isDevDependency: declaredInfo ? declaredInfo.sections.has('devDependencies') : false,
        parents: Array.from(info.parents),
        paths: uniquePaths(info.paths || []).map(p => p.map(node => (node === 'Application' ? 'Application' : node)))
      })
    }

    const total = dependencies.length
    const directCount = dependencies.filter(d => d.type === 'direct').length
    const transitiveCount = total - directCount

    return { ecosystem: 'npm', totalDependencies: total, directDependencies: directCount, transitiveDependencies: transitiveCount, dependencies }
  }

  else if (lock.dependencies) {
    // Legacy tree structure
    const nodes = new Map()
    function walkTree(tree, parentId) {
      for (const [name, info] of Object.entries(tree)) {
        const version = info.version || null
        const id = makeId(name, version)
        if (!nodes.has(id)) nodes.set(id, { name, version, parents: new Set(), children: new Set(), paths: [] })
        if (parentId) {
          nodes.get(id).parents.add(parentId)
          nodes.get(parentId).children.add(id)
        }
        if (info.dependencies) walkTree(info.dependencies, id)
      }
    }
    walkTree(lock.dependencies, null)

    // Link declared direct deps to root
    const rootId = 'Application'
    nodes.set(rootId, { name: 'Application', version: null, parents: new Set(), children: new Set(), paths: [] })
    for (const depName of Object.keys(declared)) {
      // find any node with name depName
      const found = Array.from(nodes.keys()).find(k => k.startsWith(depName + '@'))
      if (found) {
        nodes.get(found).parents.add(rootId)
        nodes.get(rootId).children.add(found)
      } else {
        // unknown resolved
        const id = makeId(depName, null)
        if (!nodes.has(id)) nodes.set(id, { name: depName, version: null, parents: new Set([rootId]), children: new Set(), paths: [] })
        nodes.get(rootId).children.add(id)
      }
    }

    // compute paths BFS similar to above
    const nodeInfo = nodes
    function computePathsLegacy() {
      const queue = [[rootId, [rootId]]]
      while (queue.length) {
        const [current, pathArr] = queue.shift()
        const cur = nodeInfo.get(current)
        if (!cur) continue
        for (const child of cur.children) {
          const childNode = nodeInfo.get(child)
          if (!childNode) continue
          const newPath = [...pathArr, child]
          childNode.paths.push(newPath.map(id => (id === rootId ? 'Application' : id)))
          queue.push([child, newPath])
        }
      }
    }
    computePathsLegacy()

    for (const [id, info] of nodeInfo.entries()) {
      if (id === rootId) continue
      const isDirect = info.parents.has(rootId)
      const declaredInfo = declared[info.name]
      dependencies.push({
        name: info.name,
        requestedVersion: declaredInfo ? declaredInfo.requestedVersion : null,
        resolvedVersion: info.version || null,
        type: isDirect ? 'direct' : 'transitive',
        dependencySection: declaredInfo ? Array.from(declaredInfo.sections)[0] : null,
        isOptional: declaredInfo ? declaredInfo.sections.has('optionalDependencies') : false,
        isDevDependency: declaredInfo ? declaredInfo.sections.has('devDependencies') : false,
        parents: Array.from(info.parents),
        paths: uniquePaths(info.paths || [])
      })
    }

    const total = dependencies.length
    const directCount = dependencies.filter(d => d.type === 'direct').length
    const transitiveCount = total - directCount
    return { ecosystem: 'npm', totalDependencies: total, directDependencies: directCount, transitiveDependencies: transitiveCount, dependencies }
  }

  else {
    throw new Error('Unsupported lockfile format')
  }
}

module.exports = { analyze }
