const { analyze } = require('../src/services/riskAnalyzer')
const { severityToScore, scoreToLevel } = require('../src/services/riskAnalyzer')

test('severity to score mapping', () => {
  expect(severityToScore({ severity: 'CRITICAL' })).toBe(100)
  expect(severityToScore({ severity: 'HIGH' })).toBe(80)
  expect(severityToScore({ severity: 'MEDIUM' })).toBe(60)
  expect(severityToScore({ severity: 'LOW' })).toBe(30)
  expect(severityToScore({})).toBe(0)
})

test('score to level mapping', () => {
  expect(scoreToLevel(95)).toBe('CRITICAL')
  expect(scoreToLevel(75)).toBe('HIGH')
  expect(scoreToLevel(50)).toBe('MEDIUM')
  expect(scoreToLevel(10)).toBe('LOW')
  expect(scoreToLevel(0)).toBe('UNKNOWN')
})
