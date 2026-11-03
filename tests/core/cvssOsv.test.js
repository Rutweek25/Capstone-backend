const { cvss3Base, cvss2Base, scoreVector, qualitative } = require('../../src/core/cvss')
const { evalRange, matchRecord, clusterAliases, extractSeverity, OsvLocalProvider, OsvHttpProvider, scanComponents } = require('../../src/core/osv')

describe('CVSS base scores (FIRST specification)', () => {
  test.each([
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
    ['CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', 7.2],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 5.3],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
    ['CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', 5.5],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0],
    ['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N', 0.0]
  ])('%s -> %s', (v, s) => { expect(cvss3Base(v).base).toBe(s) })
  test('CVSS v2', () => { expect(cvss2Base('AV:N/AC:L/Au:N/C:P/I:P/A:P').base).toBe(7.5) })
  test('CVSS v4 via reference implementation', () => {
    expect(scoreVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N').base).toBe(9.3)
  })
  test('qualitative bands', () => {
    expect([qualitative(9.0), qualitative(8.9), qualitative(4.0), qualitative(0.1), qualitative(0)]).toEqual(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'])
  })
})

const LODASH = {
  id: 'GHSA-jf85-cpcp-j695', aliases: ['CVE-2019-10744'], summary: 'Prototype Pollution in lodash',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H' }],
  affected: [
    { package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.12' }] }] },
    { package: { ecosystem: 'npm', name: 'lodash-es' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.14' }] }] },
    { package: { ecosystem: 'RubyGems', name: 'lodash-rails' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.12' }] }] }
  ],
  database_specific: { severity: 'CRITICAL', cwe_ids: ['CWE-1321'] }
}

describe('OSV range evaluation and matching', () => {
  test('introduced/fixed and last_affected semantics, multiple intervals', () => {
    const r = { type: 'ECOSYSTEM', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }, { introduced: '2.0.0' }, { last_affected: '2.3.0' }] }
    expect(evalRange(r, '0.9.0').affected).toBe(false)
    expect(evalRange(r, '1.1.5')).toMatchObject({ affected: true, fixed: '1.2.0' })
    expect(evalRange(r, '1.2.0').affected).toBe(false)
    expect(evalRange(r, '2.3.0')).toMatchObject({ affected: true, lastAffected: '2.3.0', fixed: null })
    expect(evalRange(r, '2.3.1').affected).toBe(false)
  })
  test('fixed version is taken from the matching package only (v1 merged all packages/ecosystems)', () => {
    expect(matchRecord(LODASH, 'lodash', '4.17.11').fixed).toBe('4.17.12')
    expect(matchRecord(LODASH, 'lodash-es', '4.17.11').fixed).toBe('4.17.14')
    expect(matchRecord(LODASH, 'lodash', '4.17.12')).toBeNull()
  })
  test('severity is computed from the CVSS vector (v1 looked for a non-existent "cvss" field)', () => {
    expect(extractSeverity(LODASH)).toMatchObject({ score: 9.1, severity: 'CRITICAL', imputed: false })
    expect(extractSeverity({ database_specific: { severity: 'MODERATE' } })).toMatchObject({ severity: 'MEDIUM', imputed: true })
  })
  test('alias clustering counts GHSA and CVE records of one flaw once', () => {
    const cl = clusterAliases([LODASH, { id: 'CVE-2019-10744', aliases: ['GHSA-jf85-cpcp-j695'], affected: [] }])
    expect(cl).toHaveLength(1)
    expect(cl[0].canonical).toBe('GHSA-jf85-cpcp-j695')
  })
})

describe('OSV providers', () => {
  const comps = [{ key: 'lodash@4.17.11', name: 'lodash', version: '4.17.11' }, { key: 'ms@2.1.3', name: 'ms', version: '2.1.3' }]
  test('local mirror', async () => {
    const r = await scanComponents(comps, new OsvLocalProvider({ records: { [LODASH.id]: LODASH } }))
    expect(r.findings).toHaveLength(1)
    expect(r.findings[0]).toMatchObject({ vulnerabilityId: 'GHSA-jf85-cpcp-j695', cvssScore: 9.1, fixedVersion: '4.17.12', fixAvailable: true })
  })
  test('HTTP provider hydrates the ids returned by /v1/querybatch and retries transient errors', async () => {
    let calls429 = 0
    const http = {
      post: async (url, body) => ({ data: { results: body.queries.map(q => (q.package.name === 'lodash' ? { vulns: [{ id: LODASH.id, modified: '2025-01-01T00:00:00Z' }] } : {})) } }),
      get: async (url) => {
        if (calls429++ === 0) { const e = new Error('rate limited'); e.response = { status: 429 }; throw e }
        expect(url).toMatch(/\/v1\/vulns\/GHSA-jf85-cpcp-j695$/)
        return { data: LODASH }
      }
    }
    const p = new OsvHttpProvider({ http, sleep: async () => {} })
    const r = await scanComponents(comps, p)
    expect(r.complete).toBe(true)
    expect(r.findings[0]).toMatchObject({ severity: 'CRITICAL', cvssScore: 9.1, fixedVersion: '4.17.12' })
  })
  test('HTTP provider reports incompleteness instead of silently passing (fail-closed)', async () => {
    const http = { post: async () => { const e = new Error('down'); e.response = { status: 503 }; throw e }, get: async () => ({}) }
    const r = await scanComponents(comps, new OsvHttpProvider({ http, sleep: async () => {}, retries: 1 }))
    expect(r.complete).toBe(false)
  })
})
