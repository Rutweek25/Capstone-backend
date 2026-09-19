const { normalizeLicenseString, DEFAULT_POLICY } = require('../src/services/licenseAnalyzer')

test('normalize simple MIT', () => {
  const r = normalizeLicenseString('MIT')
  expect(r.spdx).toBe('MIT')
})

test('normalize apache variations', () => {
  const r = normalizeLicenseString('Apache License 2.0')
  expect(r.spdx).toBe('Apache-2.0')
})

test('normalize OR expression', () => {
  const r = normalizeLicenseString('MIT OR Apache-2.0')
  expect(Array.isArray(r.spdx)).toBe(true)
  expect(r.spdx).toContain('MIT')
  expect(r.spdx).toContain('Apache-2.0')
})
