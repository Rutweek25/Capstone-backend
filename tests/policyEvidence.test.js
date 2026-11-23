/**
 * Regression: the web policy engine must count the same inventory evidence as the core engine
 * (core/analyze.js). Found with a test project whose package.json declares a dependency that is
 * missing from package-lock.json: the CLI reported EVD-001 REVIEW, the web app reported PASS.
 */
const mongoose = require('mongoose')
const { MongoMemoryServer } = require('mongodb-memory-server')
const Project = require('../src/models/Project')
const Dependency = require('../src/models/Dependency')
const { evaluatePolicies } = require('../src/services/policyEngine')

jest.setTimeout(60000)

let mongoServer

beforeAll(async () => {
  mongoServer = await MongoMemoryServer.create()
  await mongoose.connect(mongoServer.getUri('sdscc_policy_evidence'))
})

afterAll(async () => {
  await mongoose.disconnect()
  if (mongoServer) await mongoServer.stop()
})

async function analyzedProject(extra = {}) {
  return Project.create({
    name: 'evidence', originalFileName: 'evidence.zip', uploadPath: '/tmp/evidence.zip', ecosystem: 'npm', status: 'uploaded',
    analysisStatus: 'VALID', analyzedAt: new Date(), lockfileVersion: 3,
    dependencyAnalysisStatus: 'COMPLETED', vulnerabilityAnalysisStatus: 'COMPLETED', licenseAnalysisStatus: 'COMPLETED', riskAnalysisStatus: 'COMPLETED',
    sbomQualityScore: 95, sbomIntegrityStatus: 'VERIFIED',
    ...extra
  })
}

const dep = (projectId, name, version, extra = {}) => ({
  projectId, name, resolvedVersion: version, requestedVersion: version ? `^${version}` : '^1.3.0',
  type: 'direct', scope: 'prod', depth: 1, parentNames: ['Application'], ...extra
})

const evd = r => r.trace.find(t => t.ruleId === 'EVD-001')

test('complete inventory: EVD-001 passes', async () => {
  const p = await analyzedProject()
  await Dependency.create([dep(p._id, 'lodash', '4.17.21')])
  const r = await evaluatePolicies(p._id)
  expect(evd(r).verdict).toBe('PASS')
  expect(r.incompleteStages).toEqual([])
})

test('declared dependency missing from the lockfile: EVD-001 requires review (as in the CLI)', async () => {
  const p = await analyzedProject()
  await Dependency.create([dep(p._id, 'lodash', '4.17.21'), dep(p._id, 'left-pad', null, { unresolved: true })])
  const r = await evaluatePolicies(p._id)
  expect(evd(r).verdict).toBe('REVIEW')
  expect(r.incompleteStages).toEqual(['inventory: 1 declared dependencies missing from lockfile'])
  expect(r.overall).toBe('REVIEW')
})

test('no lockfile: EVD-001 requires review', async () => {
  const p = await analyzedProject({ lockfileVersion: null })
  await Dependency.create([dep(p._id, 'lodash', null, { unresolved: true })])
  const r = await evaluatePolicies(p._id)
  expect(evd(r).verdict).toBe('REVIEW')
  expect(r.incompleteStages).toContain('inventory: no lockfile, transitive dependencies unknown')
})
