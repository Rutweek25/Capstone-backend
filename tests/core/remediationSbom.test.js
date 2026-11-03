const { minimalSafeVersion, computeFixes, specRange, isBreaking } = require('../../src/core/remediation')
const { buildGraph, ROOT_KEY } = require('../../src/core/lockfileGraph')
const { computeMetrics } = require('../../src/core/graphMetrics')
const { buildCycloneDX, sign, verify, generateKeyPair, jcs, sriToHashes } = require('../../src/core/sbom')
const { assessQuality } = require('../../src/core/sbomQuality')
const { validateBom } = require('../../src/core/schemaValidator')

const f = (id, ranges) => ({ vulnerabilityId: id, componentKey: 'x', affectedRanges: ranges, affectedVersions: [] })

describe('minimal safe version (fixed-point iteration)', () => {
  test('jumping past one fix can land in another advisory interval', () => {
    const findings = [
      f('A', [{ introduced: '0', fixed: '1.2.0' }]),
      f('B', [{ introduced: '1.1.0', fixed: '1.1.9' }, { introduced: '1.2.0', fixed: '1.3.1' }])
    ]
    expect(minimalSafeVersion('1.1.5', findings).version).toBe('1.3.1')
  })
  test('chains of adjacent intervals across advisories terminate at the minimal safe version', () => {
    const findings = [
      f('A', [{ introduced: '1.0.0', fixed: '1.1.0' }, { introduced: '1.1.0', fixed: '1.3.0' }]),
      f('B', [{ introduced: '1.2.0', fixed: '1.4.0' }])
    ]
    const r = minimalSafeVersion('1.0.5', findings)
    expect(r.version).toBe('1.4.0')
    expect(r.iterations).toBe(3)
  })
  test('no fixed release -> null', () => {
    expect(minimalSafeVersion('2.0.0', [f('C', [{ introduced: '0', fixed: null, lastAffected: null }])]).version).toBeNull()
  })
  test('breaking-change detection follows npm caret semantics (0.x minor is breaking)', () => {
    expect(isBreaking('1.2.3', '1.9.0')).toBe(false)
    expect(isBreaking('1.2.3', '2.0.0')).toBe(true)
    expect(isBreaking('0.2.3', '0.3.0')).toBe(true)
  })
  test('spec ranges', () => {
    expect(specRange('npm:string-width@^4.2.0')).toBe('^4.2.0')
    expect(specRange('github:user/repo')).toBeNull()
    expect(specRange('~3.5.2')).toBe('~3.5.2')
  })
})

describe('fixability classes from the graph', () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      '': {},
      'node_modules/a': { version: '1.0.0', dependencies: { v: '~1.0.0' } },
      'node_modules/b': { version: '1.0.0', dependencies: { w: '^1.0.0' } },
      'node_modules/v': { version: '1.0.1' },
      'node_modules/w': { version: '1.0.1' },
      'node_modules/d': { version: '1.0.0' }
    }
  }
  const g = buildGraph(lock, { name: 'app', version: '1.0.0', dependencies: { a: '1', b: '1', d: '1.0.0' } })
  const fx = computeFixes([
    { componentKey: 'v@1.0.1', vulnerabilityId: 'V', affectedRanges: [{ introduced: '0', fixed: '1.1.0' }] },
    { componentKey: 'w@1.0.1', vulnerabilityId: 'W', affectedRanges: [{ introduced: '0', fixed: '1.0.5' }] },
    { componentKey: 'd@1.0.0', vulnerabilityId: 'D', affectedRanges: [{ introduced: '0', fixed: '1.0.2' }] }
  ], g)
  test('classes', () => {
    expect(fx.get('w@1.0.1').fixability).toBe('LOCK_REFRESH') // ^1.0.0 admits 1.0.5
    expect(fx.get('v@1.0.1').fixability).toBe('OVERRIDE') // ~1.0.0 excludes 1.1.0
    expect(fx.get('d@1.0.0').fixability).toBe('DIRECT_BUMP') // root pins 1.0.0
    expect(fx.get('v@1.0.1').overrides).toEqual({ v: '1.1.0' })
  })
})

describe('CycloneDX 1.6 SBOM', () => {
  const pkg = { name: 'app', version: '1.0.0', license: 'MIT', dependencies: { '@s/a': '1' } }
  const lock = { lockfileVersion: 3, packages: { '': {}, 'node_modules/@s/a': { version: '1.0.0', integrity: 'sha512-' + Buffer.alloc(64, 1).toString('base64'), license: 'MIT', dependencies: { b: '1' } }, 'node_modules/b': { version: '2.0.0', license: 'ISC' } } }
  const g = buildGraph(lock, pkg)
  const bom = buildCycloneDX(g, { metrics: computeMetrics(g).perNode, timestamp: '2026-01-01T00:00:00.000Z' })
  test('schema-valid, purls as bom-refs, parent -> child dependency direction (v1 was inverted)', () => {
    expect(validateBom(bom).valid).toBe(true)
    const a = bom.dependencies.find(d => d.ref === 'pkg:npm/%40s/a@1.0.0')
    expect(a.dependsOn).toEqual(['pkg:npm/b@2.0.0'])
    expect(bom.dependencies.find(d => d.ref === 'pkg:npm/app@1.0.0').dependsOn).toEqual(['pkg:npm/%40s/a@1.0.0'])
    expect(bom.components.find(c => c.name === 'a').group).toBe('@s')
    expect(bom.components.find(c => c.name === 'a').hashes[0].alg).toBe('SHA-512')
  })
  test('deterministic serial number for identical input', () => {
    const again = buildCycloneDX(g, { metrics: computeMetrics(g).perNode, timestamp: '2027-01-01T00:00:00.000Z' })
    expect(again.serialNumber).toBe(bom.serialNumber)
  })
  test('JCS canonical form sorts keys', () => { expect(jcs({ b: 1, a: [true, null, 'x'] })).toBe('{"a":[true,null,"x"],"b":1}') })
  test('Ed25519/JSF signature detects tampering and foreign keys', () => {
    const k = generateKeyPair()
    const signed = sign(bom, k.privateKeyPem)
    expect(validateBom(signed).valid).toBe(true)
    expect(verify(signed, k.publicKeyPem).valid).toBe(true)
    const tampered = JSON.parse(JSON.stringify(signed)); tampered.components[0].version = '9.9.9'
    expect(verify(tampered, k.publicKeyPem).valid).toBe(false)
    const other = generateKeyPair()
    expect(verify(sign(tampered, other.privateKeyPem), k.publicKeyPem).valid).toBe(false)
  })
  test('NTIA-based quality distinguishes v1-style BOMs', () => {
    const q2 = assessQuality(bom, { schemaValid: true })
    const v1Like = { bomFormat: 'CycloneDX', specVersion: '1.4', metadata: { timestamp: 't' }, components: [{ type: 'library', name: 'b', version: '2.0.0', purl: null }], dependencies: [{ ref: 'b@2.0.0', dependsOn: ['app@1.0.0'] }] }
    const q1 = assessQuality(v1Like)
    expect(q2.ntiaScore).toBeGreaterThan(q1.ntiaScore)
    expect(q1.danglingReferences).toBeGreaterThan(0)
  })
  test('SRI -> hex hashes', () => { expect(sriToHashes('sha1-' + Buffer.from('abc').toString('base64'))[0]).toEqual({ alg: 'SHA-1', content: '616263' }) })
})
