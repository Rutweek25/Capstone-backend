const mongoose = require('mongoose')
const fs = require('fs')
const path = require('path')
const os = require('os')
const yazl = require('yazl')
const { MongoMemoryServer } = require('mongodb-memory-server')
jest.mock('axios')
const axios = require('axios')

const Project = require('../src/models/Project')
const Dependency = require('../src/models/Dependency')
const Vulnerability = require('../src/models/Vulnerability')
const License = require('../src/models/License')
const RiskAnalysis = require('../src/models/RiskAnalysis')
const SBOM = require('../src/models/SBOM')
const Policy = require('../src/models/Policy')
const Recommendation = require('../src/models/Recommendation')
const ComplianceReport = require('../src/models/ComplianceReport')

const vulnerabilityAnalyzer = require('../src/services/vulnerabilityAnalyzer')
const licenseAnalyzer = require('../src/services/licenseAnalyzer')
const riskAnalyzer = require('../src/services/riskAnalyzer')
const sbomGenerator = require('../src/services/sbomGenerator')
const policyEngine = require('../src/services/policyEngine')
const recommendationEngine = require('../src/services/recommendationEngine')
const complianceReportGenerator = require('../src/services/complianceReportGenerator')

// Helper to create a dummy zip
async function createDummyZip(fileName) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-test-'))
  const zipPath = path.join(tmpDir, fileName)
  const zip = new yazl.ZipFile()
  zip.addBuffer(Buffer.from(JSON.stringify({ name: fileName, version: '1.0.0' })), 'package.json')
  zip.end()
  const ws = fs.createWriteStream(zipPath)
  await new Promise((resolve, reject) => {
    zip.outputStream.pipe(ws).on('close', resolve).on('error', reject)
  })
  return { zipPath, tmpDir }
}

describe('Multi-Project Data Isolation & Pipeline Test Suite', () => {
  let mongoServer
  let projectA
  let projectB
  let zipAInfo
  let zipBInfo

  beforeAll(async () => {
    mongoServer = await MongoMemoryServer.create()
    await mongoose.connect(mongoServer.getUri('sdscc_isolation_test'))

    zipAInfo = await createDummyZip('alpha.zip')
    zipBInfo = await createDummyZip('beta.zip')
  })

  afterAll(async () => {
    await mongoose.connection.dropDatabase()
    await mongoose.disconnect()
    await mongoServer.stop()

    try {
      if (zipAInfo) fs.rmSync(zipAInfo.tmpDir, { recursive: true, force: true })
      if (zipBInfo) fs.rmSync(zipBInfo.tmpDir, { recursive: true, force: true })
    } catch (e) {
      // ignore cleanup error
    }
  })

  test('1. Setup: Creates Project A and Project B with distinct dependencies', async () => {
    projectA = await Project.create({
      name: 'alpha-service',
      projectName: 'Alpha Service',
      projectVersion: '1.2.0',
      ecosystem: 'npm',
      originalFileName: 'alpha.zip',
      uploadPath: zipAInfo.zipPath,
      analysisStatus: 'VALID',
      analyzedAt: new Date(),
      dependencyAnalysisStatus: 'COMPLETED',
      lockfileVersion: 3, // analyzed from a v3 lockfile; without one, EVD-001 (incomplete inventory) applies
      sbomQualityScore: 95,
      sbomIntegrityStatus: 'VERIFIED'
    })

    projectB = await Project.create({
      name: 'beta-platform',
      projectName: 'Beta Platform',
      projectVersion: '3.0.0',
      ecosystem: 'npm',
      originalFileName: 'beta.zip',
      uploadPath: zipBInfo.zipPath,
      analysisStatus: 'VALID',
      analyzedAt: new Date(),
      dependencyAnalysisStatus: 'COMPLETED',
      lockfileVersion: 3, // analyzed from a v3 lockfile; without one, EVD-001 (incomplete inventory) applies
      sbomQualityScore: 95,
      sbomIntegrityStatus: 'VERIFIED'
    })

    expect(projectA._id).toBeDefined()
    expect(projectB._id).toBeDefined()
    expect(projectA._id.toString()).not.toEqual(projectB._id.toString())

    // Dependencies for Project A
    await Dependency.create([
      {
        projectId: projectA._id,
        name: 'express',
        requestedVersion: '^4.18.2',
        resolvedVersion: '4.18.2',
        type: 'direct',
        isDevDependency: false
      },
      {
        projectId: projectA._id,
        name: 'lodash',
        requestedVersion: '^4.17.15',
        resolvedVersion: '4.17.15',
        type: 'transitive',
        parentNames: ['express'],
        isDevDependency: false
      }
    ])

    // Dependencies for Project B
    await Dependency.create([
      {
        projectId: projectB._id,
        name: 'react',
        requestedVersion: '^18.2.0',
        resolvedVersion: '18.2.0',
        type: 'direct',
        isDevDependency: false
      },
      {
        projectId: projectB._id,
        name: 'axios',
        requestedVersion: '^1.6.0',
        resolvedVersion: '1.6.0',
        type: 'direct',
        isDevDependency: false
      }
    ])

    const depsA = await Dependency.find({ projectId: projectA._id })
    const depsB = await Dependency.find({ projectId: projectB._id })

    expect(depsA).toHaveLength(2)
    expect(depsB).toHaveLength(2)
    expect(depsA.map(d => d.name)).toEqual(expect.arrayContaining(['express', 'lodash']))
    expect(depsB.map(d => d.name)).toEqual(expect.arrayContaining(['react', 'axios']))
  })

  test('2. Vulnerability Analysis: Strict isolation and re-analysis idempotence', async () => {
    // Project A OSV response (lodash has Critical CVE)
    axios.post.mockResolvedValueOnce({
      data: {
        results: [
          { vulns: [] }, // express
          {
            vulns: [
              {
                id: 'OSV-ALPHA-1',
                aliases: ['CVE-2021-23337'],
                summary: 'Prototype Pollution in lodash',
                severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], // OSV schema: CVSS vector string
                database_specific: { severity: 'CRITICAL' }
              }
            ]
          } // lodash
        ]
      }
    })

    const resA = await vulnerabilityAnalyzer.analyze(projectA._id)
    expect(resA.summary.totalVulnerabilities).toBe(1)
    expect(resA.summary.critical).toBe(1)

    // Project B OSV response (react is index 0, axios is index 1)
    axios.post.mockResolvedValueOnce({
      data: {
        results: [
          { vulns: [] }, // react (index 0)
          {
            vulns: [
              {
                id: 'OSV-BETA-1',
                aliases: ['CVE-2023-45857'],
                summary: 'CSRF in axios',
                severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N' }], // OSV schema: CVSS vector string
                database_specific: { severity: 'LOW' }
              }
            ]
          } // axios (index 1)
        ]
      }
    })

    const resB = await vulnerabilityAnalyzer.analyze(projectB._id)
    expect(resB.summary.totalVulnerabilities).toBe(1)
    expect(resB.summary.low).toBe(1)

    // Verify database isolation
    const vulnsA = await Vulnerability.find({ projectId: projectA._id })
    const vulnsB = await Vulnerability.find({ projectId: projectB._id })

    expect(vulnsA).toHaveLength(1)
    expect(vulnsA[0].vulnerabilityId).toBe('OSV-ALPHA-1')
    expect(vulnsA[0].packageName).toBe('lodash')

    expect(vulnsB).toHaveLength(1)
    expect(vulnsB[0].vulnerabilityId).toBe('OSV-BETA-1')
    expect(vulnsB[0].packageName).toBe('axios')

    // Re-run Project A analysis - ensure no duplicate records
    axios.post.mockResolvedValueOnce({
      data: {
        results: [
          { vulns: [] }, // express
          {
            vulns: [
              {
                id: 'OSV-ALPHA-1',
                aliases: ['CVE-2021-23337'],
                summary: 'Prototype Pollution in lodash',
                severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], // OSV schema: CVSS vector string
                database_specific: { severity: 'CRITICAL' }
              }
            ]
          } // lodash
        ]
      }
    })
    await vulnerabilityAnalyzer.analyze(projectA._id)
    const vulnsAAfter = await Vulnerability.find({ projectId: projectA._id })
    expect(vulnsAAfter).toHaveLength(1)
  })

  test('3. License Analysis: License detection is correctly isolated per project', async () => {
    // Project A: express=MIT, lodash=GPL-3.0
    const licA1 = await License.create({
      projectId: projectA._id,
      dependencyId: (await Dependency.findOne({ projectId: projectA._id, name: 'express' }))._id,
      packageName: 'express',
      detectedLicense: 'MIT',
      spdxIdentifier: 'MIT',
      normalizedLicense: 'MIT',
      complianceStatus: 'APPROVED'
    })
    const licA2 = await License.create({
      projectId: projectA._id,
      dependencyId: (await Dependency.findOne({ projectId: projectA._id, name: 'lodash' }))._id,
      packageName: 'lodash',
      detectedLicense: 'GPL-3.0-only',
      spdxIdentifier: 'GPL-3.0-only',
      normalizedLicense: 'GPL-3.0',
      complianceStatus: 'REVIEW'
    })

    // Project B: react=MIT, axios=Apache-2.0
    const licB1 = await License.create({
      projectId: projectB._id,
      dependencyId: (await Dependency.findOne({ projectId: projectB._id, name: 'react' }))._id,
      packageName: 'react',
      detectedLicense: 'MIT',
      spdxIdentifier: 'MIT',
      normalizedLicense: 'MIT',
      complianceStatus: 'APPROVED'
    })
    const licB2 = await License.create({
      projectId: projectB._id,
      dependencyId: (await Dependency.findOne({ projectId: projectB._id, name: 'axios' }))._id,
      packageName: 'axios',
      detectedLicense: 'Apache-2.0',
      spdxIdentifier: 'Apache-2.0',
      normalizedLicense: 'Apache-2.0',
      complianceStatus: 'APPROVED'
    })

    projectA.approvedLicenses = 1
    projectA.reviewLicenses = 1
    projectA.unknownLicenses = 0
    await projectA.save()

    projectB.approvedLicenses = 2
    projectB.reviewLicenses = 0
    projectB.unknownLicenses = 0
    await projectB.save()

    const allLicA = await License.find({ projectId: projectA._id })
    const allLicB = await License.find({ projectId: projectB._id })

    expect(allLicA).toHaveLength(2)
    expect(allLicB).toHaveLength(2)
    expect(allLicA.map(l => l.spdxIdentifier)).toEqual(expect.arrayContaining(['MIT', 'GPL-3.0-only']))
    expect(allLicB.map(l => l.spdxIdentifier)).toEqual(expect.arrayContaining(['MIT', 'Apache-2.0']))

    // License records were inserted directly, so mark the stage as completed (v2 policies are
    // fail-closed: an unfinished license stage would otherwise yield REVIEW via rule EVD-001)
    await Project.updateMany({ _id: { $in: [projectA._id, projectB._id] } }, { licenseAnalysisStatus: 'COMPLETED' })
  })

  test('4. Risk Analysis: Project-level and dependency-level risk isolation', async () => {
    const riskResA = await riskAnalyzer.analyze(projectA._id)
    const riskResB = await riskAnalyzer.analyze(projectB._id)

    expect(riskResA.summary.total).toBe(1) // 1 vulnerability analyzed
    expect(riskResB.summary.total).toBe(1) // 1 vulnerability analyzed

    // Project A has Critical Vuln (9.8) -> higher score
    expect(riskResA.summary.averageRiskScore).toBeGreaterThan(60)

    // Project B has Low Vuln (3.5) -> lower score
    expect(riskResB.summary.averageRiskScore).toBeLessThan(60)

    const dbRisksA = await RiskAnalysis.find({ projectId: projectA._id })
    const dbRisksB = await RiskAnalysis.find({ projectId: projectB._id })

    expect(dbRisksA).toHaveLength(1)
    expect(dbRisksB).toHaveLength(1)
    expect(dbRisksA.every(r => r.projectId.toString() === projectA._id.toString())).toBe(true)
    expect(dbRisksB.every(r => r.projectId.toString() === projectB._id.toString())).toBe(true)
  })

  test('5. SBOM Generator: Generated CycloneDX SBOMs are strictly isolated', async () => {
    const sbomA = await sbomGenerator.generateSBOM(projectA._id)
    const sbomB = await sbomGenerator.generateSBOM(projectB._id)

    expect(sbomA.bom.metadata.component.name).toBe('Alpha Service')
    expect(sbomB.bom.metadata.component.name).toBe('Beta Platform')

    const pkgNamesA = sbomA.bom.components.map(c => c.name)
    const pkgNamesB = sbomB.bom.components.map(c => c.name)

    expect(pkgNamesA).toEqual(expect.arrayContaining(['express', 'lodash']))
    expect(pkgNamesA).not.toContain('react')
    expect(pkgNamesA).not.toContain('axios')

    expect(pkgNamesB).toEqual(expect.arrayContaining(['react', 'axios']))
    expect(pkgNamesB).not.toContain('express')
    expect(pkgNamesB).not.toContain('lodash')
  })

  test('6. Policy Engine: Evaluates policy compliance individually per project', async () => {
    const policyEvalA = await policyEngine.evaluatePolicies(projectA._id)
    const policyEvalB = await policyEngine.evaluatePolicies(projectB._id)

    // Project A: a CVSS 9.8 vulnerability in a runtime dependency (lodash, depth 2) has CRITICAL
    // contextual risk, so security fails; v1 expected REVIEW because its risk formula could never
    // reach CRITICAL. The license still requires review.
    expect(policyEvalA.overall).toBe('FAIL')
    expect(policyEvalA.policies.security.result).toBe('FAIL')
    expect(policyEvalA.policies.license.result).toBe('REVIEW')

    // Project B has Low vuln and approved licenses -> should PASS
    expect(policyEvalB.overall).toBe('PASS')
    expect(policyEvalB.policies.license.result).toBe('PASS')
    expect(policyEvalB.policies.security.result).toBe('PASS')
  })

  test('7. Recommendation Engine: Generates project-specific remediation guidance', async () => {
    const recResA = await recommendationEngine.generateRecommendations(projectA._id)
    const recResB = await recommendationEngine.generateRecommendations(projectB._id)

    expect(recResA.recommendations.length).toBeGreaterThan(0)
    // Project A recommendations should mention lodash
    const aTexts = recResA.recommendations.map(r => `${r.packageName} ${r.title} ${r.description || ''} ${r.action || ''}`)
    expect(aTexts.some(t => t.toLowerCase().includes('lodash') || t.toLowerCase().includes('gpl'))).toBe(true)

    // Ensure recommendations in DB are scoped to projectId
    const dbRecsA = await Recommendation.find({ projectId: projectA._id })
    const dbRecsB = await Recommendation.find({ projectId: projectB._id })
    expect(dbRecsA.every(r => r.projectId.toString() === projectA._id.toString())).toBe(true)
    expect(dbRecsB.every(r => r.projectId.toString() === projectB._id.toString())).toBe(true)
  })

  test('8. Compliance Report: Report generation strictly reflects selected project', async () => {
    const repA = await complianceReportGenerator.generateComplianceReport(projectA._id)
    const repB = await complianceReportGenerator.generateComplianceReport(projectB._id)

    expect(repA.summary.project.name).toBe('Alpha Service')
    expect(repA.report.overallStatus).toBe('NON_COMPLIANT') // CVSS 9.8 runtime dependency (see test 6)
    expect(repA.summary.vulnerabilities.critical).toBe(1)

    expect(repB.summary.project.name).toBe('Beta Platform')
    expect(repB.report.overallStatus).toBe('COMPLIANT')
    expect(repB.summary.vulnerabilities.critical).toBe(0)

    const dbRepsA = await ComplianceReport.find({ projectId: projectA._id })
    const dbRepsB = await ComplianceReport.find({ projectId: projectB._id })
    expect(dbRepsA).toHaveLength(1)
    expect(dbRepsB).toHaveLength(1)
    expect(dbRepsA[0].summaryData.project.name).toBe('Alpha Service')
    expect(dbRepsB[0].summaryData.project.name).toBe('Beta Platform')
  })
})
