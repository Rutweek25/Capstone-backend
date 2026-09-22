const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const License = require('../models/License')
const { extractZipSecure } = require('../utils/zipUtils')
const { scanProject } = require('./projectScanner')

// Basic SPDX normalization mapping for common variants
const SPDX_MAP = {
  'MIT': ['MIT', 'MIT License', /^MIT.*/i],
  'Apache-2.0': ['Apache-2.0', 'Apache License 2.0', /^Apache\s*\/?\s*License\s*2\.0/i, /Apache-?2\.0/i],
  'BSD-2-Clause': ['BSD-2-Clause', /BSD\s*2-?Clause/i],
  'BSD-3-Clause': ['BSD-3-Clause', /BSD\s*3-?Clause/i],
  'ISC': ['ISC', /^ISC License/i],
  'MPL-2.0': ['MPL-2.0', /MPL\s*2\.0/i],
  'LGPL-2.1': ['LGPL-2.1', /LGPL\s*2\.1/i],
  'LGPL-3.0': ['LGPL-3.0', /LGPL\s*3\.0/i],
  'GPL-2.0': ['GPL-2.0', /GPL\s*2\.0/i],
  'GPL-3.0': ['GPL-3.0', /GPL\s*3\.0/i],
  'Unlicense': ['Unlicense', /Unlicense/i],
  'CC0-1.0': ['CC0-1.0', /CC0/i]
}

const DEFAULT_POLICY = {
  approved: ['MIT','Apache-2.0','BSD-2-Clause','BSD-3-Clause','ISC','Unlicense','CC0-1.0'],
  review: ['MPL-2.0','LGPL-2.1','LGPL-3.0','GPL-2.0','GPL-3.0']
}

function normalizeLicenseString(raw) {
  if (!raw) return { normalized: 'UNKNOWN', spdx: null }
  // If array
  if (Array.isArray(raw)) {
    const normalized = raw.map(r => normalizeLicenseString(r))
    const spdxs = normalized.map(n => n.spdx).filter(Boolean)
    return { normalized: raw, spdx: spdxs.length ? spdxs : null }
  }
  const s = (raw || '').trim()
  // handle expressions like 'MIT OR Apache-2.0' first so we don't match loose regexes
  if (s.includes(' OR ') || s.includes(' AND ') || s.includes('/')) {
    // split by common separators
    const parts = s.split(/\s+OR\s+|\s+AND\s+|\//i).map(p => p.trim())
    const results = parts.map(p => normalizeLicenseString(p))
    const spdxs = results.map(r => r.spdx).filter(Boolean)
    return { normalized: parts, spdx: spdxs.length ? spdxs : null }
  }

  // direct exact match
  for (const [spdx, patterns] of Object.entries(SPDX_MAP)) {
    for (const p of patterns) {
      if (typeof p === 'string' && p.toLowerCase() === s.toLowerCase()) return { normalized: spdx, spdx }
      if (p instanceof RegExp && p.test(s)) return { normalized: spdx, spdx }
    }
  }

  

  return { normalized: 'UNKNOWN', spdx: null }
}

async function findLicenseFromLock(lockPath, packageName, packageVersion) {
  if (!lockPath || !fs.existsSync(lockPath)) return null
  try {
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'))
    // modern lock: packages map
    if (lock.packages) {
      for (const [p, meta] of Object.entries(lock.packages)) {
        if (!meta) continue
        const name = meta.name || null
        const ver = meta.version || null
        if (name === packageName && (!packageVersion || ver === packageVersion)) {
          if (meta.license) return { raw: meta.license, source: 'package-lock' }
          if (meta.licenses) return { raw: meta.licenses, source: 'package-lock' }
        }
      }
    }
    // legacy lock: dependencies tree
    if (lock.dependencies) {
      function walk(deps) {
        for (const [n, info] of Object.entries(deps)) {
          if (n === packageName && (!packageVersion || info.version === packageVersion)) {
            if (info.license) return { raw: info.license, source: 'package-lock' }
            if (info.licenses) return { raw: info.licenses, source: 'package-lock' }
          }
          if (info.dependencies) {
            const r = walk(info.dependencies)
            if (r) return r
          }
        }
        return null
      }
      return walk(lock.dependencies)
    }
  } catch (e) {
    return null
  }
  return null
}

async function searchPackageJsonForLicense(rootDir, packageName, packageVersion) {
  // search for package.json files under rootDir and match name/version
  const matches = []
  async function walk(dir) {
    const entries = await fs.promises.readdir(dir, { withFileTypes: true })
    for (const e of entries) {
      const full = path.join(dir, e.name)
      if (e.isDirectory() && ['node_modules','.git','generated-sboms','reports','temp','uploads'].includes(e.name)) continue
      if (e.isFile() && e.name === 'package.json') {
        try {
          const pkg = JSON.parse(await fs.promises.readFile(full, 'utf8'))
          if (pkg.name === packageName && (!packageVersion || pkg.version === packageVersion)) {
            // license fields
            if (pkg.license || pkg.licenses) return { raw: pkg.license || pkg.licenses, source: full }
          }
        } catch (e) { }
      }
      if (e.isDirectory()) {
        const r = await walk(full)
        if (r) return r
      }
    }
    return null
  }
  try { return await walk(rootDir) } catch (e) { return null }
}

async function analyze(projectId, options = {}) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')
  if (project.dependencyAnalysisStatus !== 'COMPLETED') throw new Error('Dependency analysis must be completed before license analysis')

  let lockPath = null
  let extractDir = null
  if (project.uploadPath && fs.existsSync(project.uploadPath)) {
    const tmpBase = path.join(__dirname, '../../temp')
    await fs.promises.mkdir(tmpBase, { recursive: true })
    const id = crypto.randomBytes(8).toString('hex')
    extractDir = path.join(tmpBase, id)
    await fs.promises.mkdir(extractDir, { recursive: true })
    try {
      await extractZipSecure(project.uploadPath, extractDir)
      const scan = await scanProject(extractDir)
      lockPath = scan.packageLockPath
    } catch (err) {
      // extraction failed or not a zip
    }
  }

  const deps = await Dependency.find({ projectId }).lean()
  const results = []
  const summary = { totalDependencies: deps.length, detected: 0, unknown: 0, approved: 0, review: 0 }

  // remove previous license entries for project
  await License.deleteMany({ projectId })

  for (const d of deps) {
    const pkgName = d.name
    const pkgVersion = d.resolvedVersion
    let detected = null
    let source = null

    // try package-lock
    const fromLock = await findLicenseFromLock(lockPath, pkgName, pkgVersion)
    if (fromLock) { detected = fromLock.raw; source = fromLock.source }

    // if not found, search package.json files in extracted project
    if (!detected && extractDir) {
      const found = await searchPackageJsonForLicense(extractDir, pkgName, pkgVersion)
      if (found) { detected = found.raw; source = 'package.json' }
    }

    let detectionStatus = 'UNKNOWN'
    let normalized = null
    let spdx = null
    let compliance = 'UNKNOWN'

    if (detected) {
      detectionStatus = 'DETECTED'
      const norm = normalizeLicenseString(detected)
      normalized = norm.normalized
      spdx = norm.spdx
      // classification
      if (Array.isArray(spdx)) {
        // if any are in review list, mark REVIEW, else if all in approved mark APPROVED
        const anyReview = spdx.some(s => DEFAULT_POLICY.review.includes(s))
        const allApproved = spdx.every(s => DEFAULT_POLICY.approved.includes(s))
        if (anyReview) compliance = 'REVIEW'
        else if (allApproved) compliance = 'APPROVED'
        else compliance = 'UNKNOWN'
      } else if (typeof spdx === 'string') {
        if (DEFAULT_POLICY.approved.includes(spdx)) compliance = 'APPROVED'
        else if (DEFAULT_POLICY.review.includes(spdx)) compliance = 'REVIEW'
        else compliance = 'UNKNOWN'
      }
    } else {
      detectionStatus = 'UNKNOWN'
      normalized = 'UNKNOWN'
      spdx = null
      compliance = 'UNKNOWN'
    }

    if (detectionStatus === 'DETECTED') summary.detected++
    else summary.unknown++
    if (compliance === 'APPROVED') summary.approved++
    if (compliance === 'REVIEW') summary.review++

    const doc = await License.create({ projectId, dependencyId: d._id, packageName: pkgName, packageVersion: pkgVersion, detectedLicense: detected, normalizedLicense: normalized, spdxIdentifier: spdx, licenseSource: source, detectionStatus, complianceStatus: compliance })
    results.push(doc)
  }

  // mark SBOM as STALE if exists
  const SBOM = require('../models/SBOM')
  const sbom = await SBOM.findOne({ projectId })
  if (sbom) {
    sbom.generationStatus = 'STALE'
    await sbom.save()
    project.sbomStatus = 'STALE'
  }

  project.licenseAnalysisStatus = 'COMPLETED'
  project.licenseAnalysisCompletedAt = new Date()
  project.totalLicensedDependencies = summary.detected
  project.approvedLicenses = summary.approved
  project.reviewLicenses = summary.review
  project.unknownLicenses = summary.unknown
  await project.save()

  // cleanup
  if (extractDir) {
    try { await fs.promises.rm(extractDir, { recursive: true, force: true }) } catch (e) {}
  }

  return { results, summary }
}

module.exports = { analyze, normalizeLicenseString, DEFAULT_POLICY }
