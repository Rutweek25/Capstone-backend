const path = require('path')
const fs = require('fs')
const crypto = require('crypto')
const mongoose = require('mongoose')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const { extractZipSecure } = require('../utils/zipUtils')
const { scanProject } = require('../services/projectScanner')
const { analyze } = require('../services/dependencyAnalyzer')

exports.analyzeDependencies = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json({ analysis: { totalDependencies: 0, directDependencies: 0, transitiveDependencies: 0, dependencies: [] } })
    }
    const project = await Project.findById(req.params.id)
    if (!project) return res.status(404).json({ message: 'Project not found' })
    if (!project.uploadPath || !fs.existsSync(project.uploadPath)) return res.status(400).json({ message: 'Uploaded file not found' })

    project.dependencyAnalysisStatus = 'SCANNING'
    project.dependencyAnalysisStartedAt = new Date()
    await project.save()

    const tmpBase = path.join(__dirname, '../../temp')
    await fs.promises.mkdir(tmpBase, { recursive: true })
    const id = crypto.randomBytes(8).toString('hex')
    const extractDir = path.join(tmpBase, id)
    await fs.promises.mkdir(extractDir, { recursive: true })

    try {
      await extractZipSecure(project.uploadPath, extractDir)
    } catch (err) {
      project.dependencyAnalysisStatus = 'FAILED'
      project.dependencyAnalysisError = 'Extraction failed: ' + err.message
      await project.save()
      return res.status(400).json({ message: 'Extraction failed', detail: err.message })
    }

    let scanResult
    try { scanResult = await scanProject(extractDir) } catch (err) {
      project.dependencyAnalysisStatus = 'FAILED'
      project.dependencyAnalysisError = 'Scan failed: ' + err.message
      await project.save()
      return res.status(500).json({ message: 'Scan failed', detail: err.message })
    }

    const pkgPath = scanResult.packageJsonPath
    const lockPath = scanResult.packageLockPath

    let analysis
    try {
      analysis = await analyze(extractDir, pkgPath, lockPath)
    } catch (err) {
      project.dependencyAnalysisStatus = 'FAILED'
      project.dependencyAnalysisError = 'Dependency analysis failed: ' + err.message
      await project.save()
      return res.status(422).json({ message: 'Dependency analysis failed', detail: err.message })
    }

    try {
      await Dependency.deleteMany({ projectId: project._id })
      const docs = analysis.dependencies.map(d => ({
        projectId: project._id,
        name: d.name,
        requestedVersion: d.requestedVersion,
        resolvedVersion: d.resolvedVersion,
        type: d.type,
        dependencySection: d.dependencySection,
        parentNames: d.parents || [],
        paths: d.paths || [],
        isOptional: d.isOptional || false,
        isDevDependency: d.isDevDependency || false
      }))
      if (docs.length) await Dependency.insertMany(docs)
    } catch (err) {
      project.dependencyAnalysisStatus = 'FAILED'
      project.dependencyAnalysisError = 'DB save failed: ' + err.message
      await project.save()
      return res.status(500).json({ message: 'DB save failed', detail: err.message })
    }

    project.dependencyAnalysisStatus = 'COMPLETED'
    project.dependencyAnalysisCompletedAt = new Date()
    project.totalDependencies = analysis.totalDependencies
    project.directDependencies = analysis.directDependencies
    project.transitiveDependencies = analysis.transitiveDependencies
    await project.save()

    try { await fs.promises.rm(extractDir, { recursive: true, force: true }) } catch (e) {}

    res.json({ analysis })
  } catch (err) { next(err) }
}

const inMemoryStore = require('../utils/inMemoryStore')

exports.getDependencies = async (req, res, next) => {
  try {
    let deps = []
    if (mongoose.connection.readyState === 1) {
      deps = await Dependency.find({ projectId: req.params.id }).lean()
    } else {
      deps = inMemoryStore.dependencies.get(req.params.id) || []
    }
    const summary = { total: deps.length, direct: deps.filter(d => d.type === 'direct').length, transitive: deps.filter(d => d.type === 'transitive').length }
    res.json({ projectId: req.params.id, summary, dependencies: deps })
  } catch (err) {
    const deps = inMemoryStore.dependencies.get(req.params.id) || []
    res.json({ projectId: req.params.id, summary: { total: deps.length, direct: deps.filter(d => d.type === 'direct').length, transitive: deps.filter(d => d.type === 'transitive').length }, dependencies: deps })
  }
}

exports.getDependencyGraphData = async (req, res, next) => {
  try {
    let deps = []
    if (mongoose.connection.readyState === 1) {
      deps = await Dependency.find({ projectId: req.params.id }).lean()
    } else {
      deps = inMemoryStore.dependencies.get(req.params.id) || []
    }
    const nodes = [{ id: 'root', data: { label: 'Application' } }]
    const nodeIds = new Set(['root'])
    const edges = []
    for (const d of deps) {
      const nodeId = `${d.name}@${d.resolvedVersion || 'UNKNOWN'}`
      if (!nodeIds.has(nodeId)) { nodes.push({ id: nodeId, data: { label: nodeId, type: d.type } }); nodeIds.add(nodeId) }
      const parents = d.parentNames && d.parentNames.length ? d.parentNames : ['Application']
      for (const p of parents) {
        const src = p === 'Application' ? 'root' : p
        const edgeId = `${src}-${nodeId}`
        edges.push({ id: edgeId, source: src === 'root' ? 'root' : `${p}`, target: nodeId })
      }
    }
    res.json({ nodes, edges })
  } catch (err) {
    res.json({ nodes: [{ id: 'root', data: { label: 'Application' } }], edges: [] })
  }
}
