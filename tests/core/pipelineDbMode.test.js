/**
 * End-to-end test of the database-mode pipeline (all 10 stages + REST-shaped outputs) using
 * in-memory model fakes, an offline OSV mirror and a real-format npm v3 lockfile.
 */
const fs = require('fs'); const os = require('os'); const path = require('path')
jest.mock('../../src/models/Project', () => require('../helpers/fakeModel').fakeModel('Project'))
jest.mock('../../src/models/Dependency', () => require('../helpers/fakeModel').fakeModel('Dependency'))
jest.mock('../../src/models/Vulnerability', () => require('../helpers/fakeModel').fakeModel('Vulnerability'))
jest.mock('../../src/models/License', () => require('../helpers/fakeModel').fakeModel('License'))
jest.mock('../../src/models/RiskAnalysis', () => require('../helpers/fakeModel').fakeModel('RiskAnalysis'))
jest.mock('../../src/models/SBOM', () => require('../helpers/fakeModel').fakeModel('SBOM'))
jest.mock('../../src/models/Policy', () => require('../helpers/fakeModel').fakeModel('Policy'))
jest.mock('../../src/models/Recommendation', () => require('../helpers/fakeModel').fakeModel('Recommendation'))
jest.mock('../../src/models/ComplianceReport', () => require('../helpers/fakeModel').fakeModel('ComplianceReport'))
const mongoose = require('mongoose')

const ADVISORY = {
  id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], summary: 'Command Injection in lodash',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }],
  database_specific: { severity: 'HIGH', cwe_ids: ['CWE-77'] }
}

describe('database-mode pipeline (v2)', () => {
  let dir; let tmpKeys
  beforeAll(() => {
    Object.defineProperty(mongoose.connection, 'readyState', { configurable: true, get: () => 1 })
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-pipe-'))
    tmpKeys = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-keys-'))
    process.env.SDSCC_KEY_DIR = tmpKeys
    const mirror = path.join(dir, 'osv.json')
    fs.writeFileSync(mirror, JSON.stringify({ records: { [ADVISORY.id]: ADVISORY } }))
    process.env.OSV_MIRROR_FILE = mirror
    const ws = path.join(dir, 'ws'); fs.mkdirSync(ws)
    fs.writeFileSync(path.join(ws, 'package.json'), JSON.stringify({ name: 'shop', version: '1.0.0', license: 'MIT', dependencies: { express: '^4.17.0' }, devDependencies: { jest: '^29.0.0' } }))
    fs.writeFileSync(path.join(ws, 'package-lock.json'), JSON.stringify({
      name: 'shop', version: '1.0.0', lockfileVersion: 3, requires: true,
      packages: {
        '': { name: 'shop', version: '1.0.0', license: 'MIT', dependencies: { express: '^4.17.0' }, devDependencies: { jest: '^29.0.0' } },
        'node_modules/express': { version: '4.17.1', license: 'MIT', dependencies: { lodash: '^4.17.0', '@scope/util': '1.0.0' } },
        'node_modules/lodash': { version: '4.17.20', license: 'MIT' },
        'node_modules/@scope/util': { version: '1.0.0', license: 'GPL-3.0-only' },
        'node_modules/jest': { version: '29.7.0', dev: true, license: 'MIT', dependencies: { lodash: '^4.17.0' } }
      }
    }))
  })
  afterAll(() => { delete process.env.OSV_MIRROR_FILE; delete process.env.SDSCC_KEY_DIR })

  test('all stages run and produce consistent, non-fabricated results', async () => {
    const Project = require('../../src/models/Project')
    const { runCommonAnalysisPipeline } = require('../../src/services/pipelineService')
    const project = await Project.create({ name: 'shop.zip', ownerId: 'u1' })
    const out = await runCommonAnalysisPipeline(project, path.join(dir, 'ws'))
    expect(out.stageErrors).toEqual([])

    const deps = require('../../src/models/Dependency').rows
    expect(deps.map(d => d.componentKey).sort()).toEqual(['@scope/util@1.0.0', 'express@4.17.1', 'jest@29.7.0', 'lodash@4.17.20'])
    expect(deps.find(d => d.name === 'lodash').scope).toBe('prod') // reachable via express, not only via jest
    expect(deps.find(d => d.name === 'jest').scope).toBe('dev')

    const vulns = require('../../src/models/Vulnerability').rows
    expect(vulns).toHaveLength(1)
    expect(vulns[0]).toMatchObject({ vulnerabilityId: 'GHSA-35jh-r3h4-6jhm', severity: 'HIGH', cvssScore: 7.2, fixedVersion: '4.17.21' })

    const risks = require('../../src/models/RiskAnalysis').rows
    expect(risks[0]).toMatchObject({ fixability: 'LOCK_REFRESH', safeVersion: '4.17.21', modelVersion: 'CSR-2.0' })
    expect(risks[0].riskScore).toBeGreaterThanOrEqual(0.8 * 72)

    const lic = require('../../src/models/License').rows.find(l => l.packageName === '@scope/util')
    expect(lic).toMatchObject({ category: 'STRONG_COPYLEFT', verdict: 'FAIL', complianceStatus: 'REJECTED' })

    const sbom = require('../../src/models/SBOM').rows[0]
    expect(sbom).toMatchObject({ specVersion: '1.6', schemaValid: true, integrityStatus: 'VERIFIED' })
    const bom = JSON.parse(fs.readFileSync(sbom.filePath, 'utf8'))
    expect(bom.dependencies.find(d => d.ref === 'pkg:npm/express@4.17.1').dependsOn).toEqual(['pkg:npm/%40scope/util@1.0.0', 'pkg:npm/lodash@4.17.20'])

    const { verifyStored } = require('../../src/services/sbomGenerator')
    expect((await verifyStored(project._id)).status).toBe('VERIFIED')
    bom.components[0].version = '6.6.6'
    fs.writeFileSync(sbom.filePath, JSON.stringify(bom))
    expect((await verifyStored(project._id)).status).toBe('MODIFIED')

    const report = require('../../src/models/ComplianceReport').rows[0]
    expect(report.overallStatus).toBe('NON_COMPLIANT') // GPL-3.0 runtime dependency in an MIT project
    expect(report.summaryData.policyTrace.find(t => t.ruleId === 'LIC-001').verdict).toBe('FAIL')
    const recs = require('../../src/models/Recommendation').rows
    expect(recs.find(r => r.category === 'SECURITY').recommendedVersion).toBe('4.17.21')
    fs.rmSync(sbom.filePath, { force: true })
  })
})
