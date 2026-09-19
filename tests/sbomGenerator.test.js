const fs = require('fs')
const path = require('path')
const os = require('os')
const mongoose = require('mongoose')
const { MongoMemoryServer } = require('mongodb-memory-server')
const Project = require('../src/models/Project')
const SBOM = require('../src/models/SBOM')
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
})
