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

  test('missing package.json returns invalid with descriptive error', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const res = await scanProject(tmp)
    expect(res.status).toBe('INVALID')
    expect(res.error).toContain('package.json not found')
  })

  test('nested project directory with package.json and package-lock.json is properly discovered', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const nested = path.join(tmp, 'my-nested-service', 'inner-folder')
    await fs.promises.mkdir(nested, { recursive: true })
    await fs.promises.writeFile(path.join(nested, 'package.json'), JSON.stringify({
      name: 'nested-service',
      version: '2.1.0',
      dependencies: { express: '^4.18.2' }
    }))
    await fs.promises.writeFile(path.join(nested, 'package-lock.json'), JSON.stringify({
      name: 'nested-service',
      lockfileVersion: 2
    }))

    const res = await scanProject(tmp)
    expect(res.status).toBe('VALID')
    expect(res.projectName).toBe('nested-service')
    expect(res.projectVersion).toBe('2.1.0')
    expect(res.packageLockPath).toBe(path.join(nested, 'package-lock.json'))
  })

  test('invalid JSON in package.json returns invalid status and descriptive error', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    await fs.promises.writeFile(path.join(tmp, 'package.json'), '{ broken json syntax')
    const res = await scanProject(tmp)
    expect(res.status).toBe('INVALID')
    expect(res.error).toContain('invalid JSON format')
  })
})
