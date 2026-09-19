const fs = require('fs')
const path = require('path')
const os = require('os')
const { computeSha256 } = require('../src/services/integrityChecker')

describe('integrityChecker', () => {
  test('computes sha256 correctly and detects modification', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const file = path.join(tmp, 'a.txt')
    fs.writeFileSync(file, 'hello')
    const hash1 = computeSha256(file)
    expect(hash1).toBeDefined()
    fs.writeFileSync(file, 'hello!')
    const hash2 = computeSha256(file)
    expect(hash1).not.toBe(hash2)
  })
})
