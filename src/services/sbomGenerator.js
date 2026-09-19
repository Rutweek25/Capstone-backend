const path = require('path')
const fs = require('fs')
const crypto = require('crypto')
const { extractZipSecure } = require('../utils/zipUtils')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')

async function generateSBOM(projectId, options = {}) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')

  if (project.dependencyAnalysisStatus !== 'COMPLETED') {
    throw new Error('Dependency analysis must be completed before SBOM generation')
  }

  if (!project.uploadPath || !fs.existsSync(project.uploadPath)) throw new Error('Uploaded file not found')

  // Extract to temp
  const tmpBase = path.join(__dirname, '../../temp')
  await fs.promises.mkdir(tmpBase, { recursive: true })
  const id = crypto.randomBytes(8).toString('hex')
  const extractDir = path.join(tmpBase, id)
  await fs.promises.mkdir(extractDir, { recursive: true })
  try {
    await extractZipSecure(project.uploadPath, extractDir)
  } catch (err) {
    throw new Error('Extraction failed: ' + err.message)
  }

  // Read package.json
  const pkgPath = project.packageJsonPath || null
  let pkg = {}
  try { pkg = pkgPath ? JSON.parse(fs.readFileSync(pkgPath, 'utf8')) : {} } catch (e) { /* ignore */ }

  // Read dependencies from DB
  const deps = await Dependency.find({ projectId }).lean()

  // Build CycloneDX JSON
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.4',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        name: project.projectName || project.name,
        version: project.projectVersion || pkg.version || null
      }
    },
    components: [],
    dependencies: []
  }

  // Add project as component
  bom.components.push({
    type: 'application',
    name: bom.metadata.component.name,
    version: bom.metadata.component.version
  })

  // Map for component ref
  const compRef = (name, version) => `${name}@${version || 'UNKNOWN'}`

  for (const d of deps) {
    bom.components.push({
      type: 'library',
      name: d.name,
      version: d.resolvedVersion || d.requestedVersion || null,
      purl: null
    })
  }

  // Build dependencies relationships
  // root is project component
  const rootRef = compRef(bom.metadata.component.name, bom.metadata.component.version)
  const compSet = new Set(bom.components.map(c => compRef(c.name, c.version)))

  for (const d of deps) {
    const ref = compRef(d.name, d.resolvedVersion || d.requestedVersion)
    const dependsOn = (d.parents && d.parents.length) ? d.parents.map(p => {
      // parent may be 'Application' or a name
      if (p === 'Application') return rootRef
      return compRef(p.split('@')[0] || p, (p.split('@')[1] || null))
    }) : [rootRef]
    bom.dependencies.push({ ref, dependsOn: Array.from(new Set(dependsOn)) })
  }

  // Save SBOM file
  const outDir = path.join(__dirname, '../../generated-sboms')
  await fs.promises.mkdir(outDir, { recursive: true })
  const filename = `${projectId}-${Date.now()}.bom.json`
  const filePath = path.join(outDir, filename)
  fs.writeFileSync(filePath, JSON.stringify(bom, null, 2), 'utf8')

  // Compute integrity
  const hash = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex')

  return { filePath, bom, integrityHash: hash }
}

module.exports = { generateSBOM }
