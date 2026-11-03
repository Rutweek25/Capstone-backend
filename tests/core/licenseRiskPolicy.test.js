const spdx = require('../../src/core/spdx')
const risk = require('../../src/core/risk')
const policy = require('../../src/core/policy')
const v1risk = require('../../src/services/riskAnalyzer') // original v1 functions are kept for comparison

describe('SPDX expression engine', () => {
  test('precedence WITH > AND > OR', () => {
    const { ast } = spdx.parse('MIT OR Apache-2.0 AND GPL-2.0-only WITH Classpath-exception-2.0')
    expect(ast.type).toBe('OR')
    expect(ast.right.type).toBe('AND')
    expect(ast.right.right.exception).toBe('Classpath-exception-2.0')
  })
  test.each([
    ['Apache 2.0', 'Apache-2.0'], ['GPL-2.0+', 'GPL-2.0-or-later'], ['MIT/X11', 'MIT'], ['(MIT OR Apache-2.0)', 'MIT OR Apache-2.0'],
    ['BlueOak-1.0.0', 'BlueOak-1.0.0'], ['0BSD', '0BSD'], ['LGPL-2.1-or-later', 'LGPL-2.1-or-later'], ['mit', 'MIT']
  ])('normalise %s -> %s', (raw, expr) => { expect(spdx.normalize(raw).expression).toBe(expr) })
  test('legacy object/array licence fields (v1 threw a TypeError on objects)', () => {
    expect(spdx.normalize({ type: 'MIT', url: 'http://x' }).expression).toBe('MIT')
    expect(spdx.normalize([{ type: 'MIT' }, { type: 'Apache-2.0' }]).expression).toBe('MIT OR Apache-2.0')
  })
  test('OR is a choice (meet), AND is a conjunction (join)', () => {
    const ctx = { projectLicense: 'MIT' }
    expect(spdx.analyzeLicense('MIT OR GPL-3.0-only', ctx).verdict).toBe('PASS')
    expect(spdx.analyzeLicense('MIT AND GPL-3.0-only', ctx).verdict).toBe('FAIL')
    expect(spdx.analyzeLicense('AGPL-3.0-only', ctx)).toMatchObject({ category: 'NETWORK_COPYLEFT', verdict: 'FAIL' })
    expect(spdx.analyzeLicense('UNLICENSED', ctx).verdict).toBe('FAIL')
  })
  test('compatibility with the outbound licence', () => {
    expect(spdx.analyzeLicense('GPL-3.0-only', { projectLicense: 'GPL-3.0-or-later' }).verdict).toBe('PASS')
    expect(spdx.analyzeLicense('Apache-2.0', { projectLicense: 'GPL-2.0-only' }).verdict).toBe('FAIL')
    expect(spdx.analyzeLicense('GPL-2.0-or-later', { projectLicense: 'GPL-3.0-only' }).verdict).toBe('PASS')
  })
  test('dev-only components are capped at REVIEW and unknown dev licences pass', () => {
    expect(spdx.analyzeLicense('GPL-3.0-only', { projectLicense: 'MIT', scope: 'dev' }).verdict).toBe('REVIEW')
    expect(spdx.analyzeLicense(null, { projectLicense: 'MIT', scope: 'dev' }).verdict).toBe('PASS')
  })
})

const comp = (scope, isDirect = true) => ({ scope, isDirect })
const metric = (depth, paths = 1) => ({ depth, pathCount: BigInt(paths), log10Paths: Math.log10(paths) })
const score = (cvss, c, m) => risk.scoreFindings([{ componentKey: 'k', cvssScore: cvss, severity: 'X' }], new Map([['k', c]]), new Map([['k', m]]))[0]

describe('contextual risk model properties', () => {
  test('calibration at the root: direct production dependency -> CSR = 10 x CVSS', () => {
    for (const s of [9.8, 7.5, 5.3, 2.1]) expect(score(s, comp('prod'), metric(1)).riskScore).toBeCloseTo(10 * s, 5)
  })
  test('bounded attenuation: production scope never drops more than one band', () => {
    for (let d = 1; d <= 40; d++) {
      const r = score(9.0, comp('prod', false), metric(d))
      expect(r.riskScore).toBeGreaterThanOrEqual(72 - 1e-9)
      expect(['CRITICAL', 'HIGH']).toContain(r.riskLevel)
    }
  })
  test('monotone: non-increasing in depth, non-decreasing in severity and path multiplicity', () => {
    let prev = Infinity
    for (let d = 1; d < 20; d++) { const r = score(8.0, comp('prod'), metric(d)).riskScore; expect(r).toBeLessThanOrEqual(prev); prev = r }
    expect(score(8.1, comp('prod'), metric(4)).riskScore).toBeGreaterThan(score(8.0, comp('prod'), metric(4)).riskScore)
    expect(score(8.0, comp('prod'), metric(4, 1000)).riskScore).toBeGreaterThanOrEqual(score(8.0, comp('prod'), metric(4, 1)).riskScore)
  })
  test('bounded attenuation for build-time scope: at most two bands (CVSS-critical dev finding stays >= MEDIUM)', () => {
    for (let d = 1; d <= 40; d++) {
      const r = score(9.0, comp('dev', false), metric(d))
      expect(r.riskScore).toBeGreaterThanOrEqual(40)
    }
  })
  test('severity dominance: within the runtime scope a 25% higher CVSS is never ranked lower', () => {
    for (let d1 = 1; d1 < 15; d1++) for (let d2 = 1; d2 < 15; d2++) for (const p2 of [1, 10, 1e6]) {
      expect(score(7.5, comp('prod', false), metric(d1, 1)).riskScore).toBeGreaterThanOrEqual(score(6.0, comp('prod', false), metric(d2, p2)).riskScore)
    }
  })
  test('scope order prod >= optional >= dev', () => {
    const p = score(9.8, comp('prod'), metric(3)).riskScore
    const o = score(9.8, comp('optional'), metric(3)).riskScore
    const d = score(9.8, comp('dev'), metric(3)).riskScore
    expect(p).toBeGreaterThanOrEqual(o); expect(o).toBeGreaterThanOrEqual(d)
  })
  test('v1 formula reproduced exactly (and its defects: CVSS 10 can be MEDIUM, fix availability raises "risk")', () => {
    const v1 = risk.v1Score({ cvssScore: 10, isDirect: false, pathCount: 1, fixAvailable: false, licenseStatus: 'APPROVED' })
    const orig = Math.round(v1risk.severityToScore({ cvssScore: 10 }) * 0.5 + v1risk.dependencyContextScore({ type: 'transitive', paths: [1] }).score * 0.2 + 0 + 0)
    expect(v1.score).toBe(orig)
    expect(v1.level).toBe('MEDIUM')
    expect(risk.v1Score({ cvssScore: 5, isDirect: true, pathCount: 1, fixAvailable: true, licenseStatus: 'APPROVED' }).score)
      .toBeGreaterThan(risk.v1Score({ cvssScore: 5, isDirect: true, pathCount: 1, fixAvailable: false, licenseStatus: 'APPROVED' }).score)
  })
  test('project aggregation is monotone (v1 used the mean)', () => {
    const a = [{ riskScore: 90, riskLevel: 'CRITICAL' }]
    const b = [...a, { riskScore: 5, riskLevel: 'LOW' }]
    expect(risk.aggregate(b).projectRiskIndex).toBeGreaterThanOrEqual(risk.aggregate(a).projectRiskIndex)
    expect(risk.aggregate(b).meanRiskScore).toBeLessThan(risk.aggregate(a).meanRiskScore) // why the mean is unsuitable
  })
})

describe('policy lattice', () => {
  const base = { licenses: [], sbom: { score: 95, integrityFailed: 0 }, evidence: { incompleteStages: 0 } }
  test('join over rules; order independence', () => {
    const f = [{ riskLevel: 'HIGH' }, { riskLevel: 'CRITICAL' }]
    const r1 = policy.evaluate({ ...base, findings: f })
    const r2 = policy.evaluate({ ...base, findings: f }, [...policy.DEFAULT_RULES].reverse())
    expect(r1.overall).toBe('FAIL'); expect(r2.overall).toBe('FAIL')
  })
  test('monotonicity: adding findings never improves the verdict (randomised)', () => {
    const levels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    for (let t = 0; t < 200; t++) {
      const f = Array.from({ length: Math.floor(Math.random() * 6) }, () => ({ riskLevel: levels[Math.floor(Math.random() * 4)], scope: 'prod' }))
      const g = [...f, { riskLevel: levels[Math.floor(Math.random() * 4)], scope: 'prod' }]
      expect(policy.RANK[policy.evaluate({ ...base, findings: g }).overall]).toBeGreaterThanOrEqual(policy.RANK[policy.evaluate({ ...base, findings: f }).overall])
    }
  })
  test('fail-closed: missing SBOM evidence cannot PASS; incomplete stages force ANALYSIS_INCOMPLETE', () => {
    const r = policy.evaluate({ findings: [], licenses: [], sbom: {}, evidence: { incompleteStages: 1 } })
    expect(r.overall).toBe('REVIEW')
    expect(policy.complianceStatus(r, true)).toBe('ANALYSIS_INCOMPLETE')
  })
  test('fail-closed: absent evidence objects yield REVIEW, never PASS', () => {
    expect(policy.evaluate({ findings: [], licenses: [] }).overall).toBe('REVIEW')
    expect(policy.evaluate({ ...base, findings: [], evidence: undefined }).overall).toBe('REVIEW')
  })
  test('organisation rules override or disable defaults', () => {
    const rules = policy.mergeRules([{ category: 'SECURITY', rules: [{ id: 'SEC-003', enabled: false }, { id: 'ORG-1', target: 'findings', where: { scope: 'prod' }, aggregate: 'count', op: '>=', threshold: 50, verdict: 'REVIEW' }] }])
    expect(rules.find(r => r.id === 'SEC-003')).toBeUndefined()
    expect(rules.find(r => r.id === 'ORG-1')).toBeDefined()
  })
})
