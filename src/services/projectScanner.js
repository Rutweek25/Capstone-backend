const fs = require('fs')
const path = require('path')

const IGNORED_DIRS = new Set(['node_modules', '.git', 'generated-sboms', 'reports', 'temp', 'uploads'])

async function readJsonSafe(filePath) {
  const txt = await fs.promises.readFile(filePath, 'utf8')
  try {
    return JSON.parse(txt)
  } catch (err) {
    const e = new Error('Invalid JSON: ' + filePath)
    e.code = 'INVALID_JSON'
    throw e
  }
}

function isInside(root, target) {
  const r = path.resolve(root)
  const t = path.resolve(target)
  return t === r || t.startsWith(r + path.sep)
}

async function findPackageJson(startDir) {
  // Prefer top-level package.json
  const candidate = path.join(startDir, 'package.json')
  try {
    await fs.promises.access(candidate)
    return candidate
  } catch (e) {
    // recursively search
  }

  const queue = [startDir]
  while (queue.length) {
    const dir = queue.shift()
    const dirents = await fs.promises.readdir(dir, { withFileTypes: true })
    for (const d of dirents) {
      if (d.isDirectory() && IGNORED_DIRS.has(d.name)) continue
      const full = path.join(dir, d.name)
      if (d.isFile() && d.name === 'package.json' && isInside(startDir, full)) return full
      if (d.isDirectory()) queue.push(full)
    }
  }
  return null
}

async function findPackageLock(startDir, preferredDir = null) {
  if (preferredDir) {
    const directCandidate = path.join(preferredDir, 'package-lock.json')
    try {
      await fs.promises.access(directCandidate)
      return directCandidate
    } catch (e) {}
  }
  const candidate = path.join(startDir, 'package-lock.json')
  try {
    await fs.promises.access(candidate)
    return candidate
  } catch (e) {
    // search
  }
  const queue = [startDir]
  while (queue.length) {
    const dir = queue.shift()
    const dirents = await fs.promises.readdir(dir, { withFileTypes: true })
    for (const d of dirents) {
      if (d.isDirectory() && IGNORED_DIRS.has(d.name)) continue
      const full = path.join(dir, d.name)
      if (d.isFile() && d.name === 'package-lock.json') return full
      if (d.isDirectory()) queue.push(full)
    }
  }
  return null
}

function summarizeDeps(pkg) {
  return {
    dependencies: pkg.dependencies ? Object.keys(pkg.dependencies).length : 0,
    devDependencies: pkg.devDependencies ? Object.keys(pkg.devDependencies).length : 0,
    peerDependencies: pkg.peerDependencies ? Object.keys(pkg.peerDependencies).length : 0,
    optionalDependencies: pkg.optionalDependencies ? Object.keys(pkg.optionalDependencies).length : 0
  }
}

async function scanProject(extractedDir) {
  // Ensure the workspace is an existing directory (v1 compared the path with itself: a no-op)
  const st = await fs.promises.stat(extractedDir).catch(() => null)
  if (!st || !st.isDirectory()) {
    throw new Error('Invalid extraction path')
  }

  const pkgPath = await findPackageJson(extractedDir)
  if (!pkgPath) {
    return {
      status: 'INVALID',
      error: 'Uploaded archive does not contain a supported project manifest (package.json not found). Please ensure your ZIP archive includes package.json at the root or within a project folder.'
    }
  }

  let pkg
  try {
    pkg = await readJsonSafe(pkgPath)
  } catch (err) {
    return {
      status: 'INVALID',
      error: 'The package.json manifest could not be parsed: invalid JSON format.'
    }
  }

  const lockPath = await findPackageLock(extractedDir, path.dirname(pkgPath))

  const dependencyCounts = summarizeDeps(pkg)

  const result = {
    ecosystem: 'npm',
    packageManager: pkg.packageManager || 'npm',
    packageJsonPath: pkgPath,
    packageLockPath: lockPath || null,
    projectName: pkg.name || null,
    projectVersion: pkg.version || null,
    projectLicense: pkg.license || pkg.licenses || null,
    dependencyCounts,
    status: 'VALID'
  }

  return result
}

module.exports = { scanProject }
