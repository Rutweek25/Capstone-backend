const fs = require('fs')
const path = require('path')
const os = require('os')
const { scanProject } = require('../src/services/projectScanner')

describe('projectScanner', () => {
  test('valid project is detected', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const proj = path.join(tmp, 'proj')
    await fs.promises.mkdir(proj)
    await fs.promises.writeFile(path.join(proj, 'package.json'), JSON.stringify({ name: 'testproj', version: '0.1.0', dependencies: { a: '^1.0.0' } }))

    const res = await scanProject(tmp)
    expect(res.status).toBe('VALID')
    expect(res.projectName).toBe('testproj')
    expect(res.dependencyCounts.dependencies).toBe(1)
  })

  test('missing package.json returns invalid', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const res = await scanProject(tmp)
    expect(res.status).toBe('INVALID')
  })
})
