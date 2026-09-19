const fs = require('fs')
const path = require('path')
const os = require('os')
const { analyze } = require('../src/services/dependencyAnalyzer')

function copyFixture(fixtureDir) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
  const dest = path.join(tmp, 'proj')
  fs.mkdirSync(dest)
  for (const f of fs.readdirSync(fixtureDir)) {
    fs.copyFileSync(path.join(fixtureDir, f), path.join(dest, f))
  }
  return dest
}

describe('dependencyAnalyzer', () => {
  test('simple direct dependencies using packages lock', async () => {
    const fixture = path.join(__dirname, 'fixtures', 'simple_direct')
    const proj = copyFixture(fixture)
    const res = await analyze(proj, path.join(proj, 'package.json'), path.join(proj, 'package-lock.json'))
    expect(res.directDependencies).toBe(1)
    expect(res.transitiveDependencies).toBe(0)
    expect(res.dependencies.find(d => d.name === 'left-pad').resolvedVersion).toBe('1.3.0')
  })

  test('direct + transitive with multiple paths', async () => {
    const fixture = path.join(__dirname, 'fixtures', 'direct_transitive')
    const proj = copyFixture(fixture)
    const res = await analyze(proj, path.join(proj, 'package.json'), path.join(proj, 'package-lock.json'))
    expect(res.directDependencies).toBe(2)
    const x = res.dependencies.find(d => d.name === 'x')
    expect(x).toBeDefined()
    expect(x.type).toBe('transitive')
    // multiple paths should exist
    expect(x.paths.length).toBeGreaterThanOrEqual(2)
  })
})
