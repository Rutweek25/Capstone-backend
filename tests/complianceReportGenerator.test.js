const { generateComplianceReport } = require('../src/services/complianceReportGenerator')

jest.setTimeout(20000)

describe('complianceReportGenerator unit tests', () => {
  test('generateComplianceReport throws error if project not found', async () => {
    await expect(generateComplianceReport('000000000000000000000000')).rejects.toThrow()
  })
})
