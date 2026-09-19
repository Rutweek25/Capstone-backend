const { generateRecommendations } = require('../src/services/recommendationEngine')

jest.setTimeout(20000)

describe('recommendationEngine unit tests', () => {
  test('generateRecommendations throws error if project not found', async () => {
    await expect(generateRecommendations('000000000000000000000000')).rejects.toThrow()
  })
})
