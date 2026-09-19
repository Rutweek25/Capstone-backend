const { calculateQuality } = require('../src/services/sbomQualityChecker')

describe('sbomQualityChecker', () => {
  test('calculates quality score correctly', () => {
    const bom = { components: [ { name: 'a', version: '1.0.0' }, { name: 'b' }, { name: 'c', version: '2.0.0' } ] }
    const res = calculateQuality(bom)
    // components = 3, required fields = 6, valid count = name+version for a (2) + c (2) + name only for b (1) => 5
    expect(res.score).toBe(Math.round((5/6)*100))
    expect(res.duplicateComponents.length).toBe(0)
  })
})
