const fs = require('fs')
const path = require('path')
const os = require('os')
const mongoose = require('mongoose')
const { MongoMemoryServer } = require('mongodb-memory-server')
const Project = require('../src/models/Project')
const SBOM = require('../src/models/SBOM')
const Dependency = require('../src/models/Dependency')
const License = require('../src/models/License')
const licenseAnalyzer = require('../src/services/licenseAnalyzer')
const { generateSBOM } = require('../src/services/sbomGenerator')

describe('sbomGenerator', () => {
  let mongoServer

  beforeAll(async () => {
    mongoServer = await MongoMemoryServer.create()
    await mongoose.connect(mongoServer.getUri('sdscc_test'))
  })

  afterAll(async () => {
    await mongoose.disconnect()
    await mongoServer.stop()
  })

  test('generates sbom for simple_direct fixture when dependency analysis completed', async () => {
    const fixture = path.join(__dirname, 'fixtures', 'simple_direct')
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const zipPath = path.join(tmp, 'proj.zip')
    // create small zip using yazl
    const yazl = require('yazl')
    const zip = new yazl.ZipFile()
    zip.addFile(path.join(fixture, 'package.json'), 'package.json')
    zip.addFile(path.join(fixture, 'package-lock.json'), 'package-lock.json')
    zip.end()
    const ws = fs.createWriteStream(zipPath)
    await new Promise((resolve, reject) => zip.outputStream.pipe(ws).on('close', resolve).on('error', reject))

    const project = await Project.create({ name: 'simple', originalFileName: 'proj.zip', uploadPath: zipPath, ecosystem: 'npm', status: 'uploaded', analysisStatus: 'pending', dependencyAnalysisStatus: 'COMPLETED' })
    const result = await generateSBOM(project._id)
    expect(result.filePath).toBeDefined()
    expect(result.bom).toBeDefined()
    expect(result.integrityHash).toBeDefined()

    // cleanup
    await fs.promises.rm(result.filePath, { force: true })
  })
  // Regression (found while running the web app): a dual-licensed package such as type-fest
  // ("MIT OR CC0-1.0") was emitted as license.id = "MIT OR CC0-1.0", which fails the CycloneDX 1.6
  // schema, so the SBOM quality score was capped at 50 and policy SBOM-001 failed the project.
  test('multi-licence SPDX expressions are emitted as license.expression and the SBOM validates', async () => {
    const project = await Project.create({ name: 'dual', originalFileName: 'dual.zip', uploadPath: '/tmp/dual.zip', ecosystem: 'npm', status: 'uploaded', analysisStatus: 'pending', dependencyAnalysisStatus: 'COMPLETED' })
    await Dependency.create([
      { projectId: project._id, name: 'type-fest', resolvedVersion: '0.21.3', requestedVersion: '^0.21.3', type: 'direct', scope: 'prod', depth: 1, parentNames: ['Application'], licenseRaw: '(MIT OR CC0-1.0)', purl: 'pkg:npm/type-fest@0.21.3' },
      { projectId: project._id, name: 'lodash', resolvedVersion: '4.17.21', requestedVersion: '^4.17.21', type: 'direct', scope: 'prod', depth: 1, parentNames: ['Application'], licenseRaw: 'MIT', purl: 'pkg:npm/lodash@4.17.21' }
    ])
    await licenseAnalyzer.analyze(project._id, { enrich: false })
    const lic = await License.findOne({ projectId: project._id, packageName: 'type-fest' }).lean()
    expect(lic.expression).toBe('MIT OR CC0-1.0')
    expect(lic.spdxIdentifier).toEqual(['MIT', 'CC0-1.0'])

    // an older record that stored the whole expression as its identifier must not leak into license.id
    await License.updateOne({ _id: lic._id }, { $set: { spdxIdentifier: 'MIT OR CC0-1.0' } })

    const result = await generateSBOM(project._id)
    expect(result.schemaValid).toBe(true)
    const tf = result.bom.components.find(c => c.name === 'type-fest')
    expect(tf.licenses).toEqual([{ expression: 'MIT OR CC0-1.0' }])
    const lo = result.bom.components.find(c => c.name === 'lodash')
    expect(lo.licenses).toEqual([{ license: { id: 'MIT' } }])
    await fs.promises.rm(result.filePath, { force: true })
  })
})
