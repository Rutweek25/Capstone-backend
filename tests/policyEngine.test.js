const { evaluatePolicies } = require('../src/services/policyEngine')

jest.setTimeout(20000)
test('evaluatePolicies missing project', async () => {
  await expect(evaluatePolicies('000000000000000000000000')).rejects.toThrow()
})
