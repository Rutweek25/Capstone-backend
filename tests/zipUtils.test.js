const fs = require('fs')
const path = require('path')
const os = require('os')
const { extractZipSecure } = require('../src/utils/zipUtils')
const yazl = require('yazl')

function makeZip(entries, outPath) {
  return new Promise((resolve, reject) => {
    const zipfile = new yazl.ZipFile()
    for (const e of entries) {
      if (e.content != null) zipfile.addBuffer(Buffer.from(e.content), e.name)
      else zipfile.addEmptyDirectory(e.name)
    }
    zipfile.end()
    zipfile.outputStream.pipe(fs.createWriteStream(outPath)).on('close', resolve).on('error', reject)
  })
}

describe('zipUtils secure extraction', () => {
  test('rejects creation of zips with path traversal entries (creation blocked)', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const zipPath = path.join(tmp, 'malicious.zip')
    // many zip creation libraries prevent adding entries with ../../ in path
    await expect(makeZip([{ name: '../../outside.txt', content: 'pwn' }], zipPath)).rejects.toThrow()
  })

  test('extracts valid zip with package files', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const zipPath = path.join(tmp, 'project.zip')
    await makeZip([
      { name: 'project/package.json', content: JSON.stringify({ name: 'p', version: '1.0.0' }) },
      { name: 'project/package-lock.json', content: JSON.stringify({ lock: true }) }
    ], zipPath)

    const extractDir = path.join(tmp, 'out')
    await fs.promises.mkdir(extractDir)
    const r = await extractZipSecure(zipPath, extractDir)
    expect(r.extracted).toBe(true)
    expect(r.entries).toBeGreaterThanOrEqual(2)
    expect(fs.existsSync(path.join(extractDir, 'project', 'package.json'))).toBe(true)
  })
  // Regression: people zip the whole project folder. node_modules alone exceeds the entry and
  // size limits (an Astro project installs tens of thousands of files), yet the analysis never
  // reads it; the lockfile describes every installed package.
  test('skips node_modules and .git instead of extracting them', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const zipPath = path.join(tmp, 'Astro.zip')
    const entries = [
      { name: 'Astro/package.json', content: JSON.stringify({ name: 'astro-site', version: '0.0.1' }) },
      { name: 'Astro/package-lock.json', content: JSON.stringify({ lockfileVersion: 3, packages: {} }) },
      { name: 'Astro/src/pages/index.astro', content: '<h1>hi</h1>' },
      { name: 'Astro/.git/HEAD', content: 'ref: refs/heads/main' }
    ]
    for (let i = 0; i < 12000; i++) entries.push({ name: `Astro/node_modules/pkg${i}/index.js`, content: 'module.exports = 1' })
    await makeZip(entries, zipPath)

    const extractDir = path.join(tmp, 'out')
    const r = await extractZipSecure(zipPath, extractDir)
    expect(r.entries).toBe(3)
    expect(r.skipped).toBe(12001)
    expect(fs.existsSync(path.join(extractDir, 'Astro', 'package-lock.json'))).toBe(true)
    expect(fs.existsSync(path.join(extractDir, 'Astro', 'node_modules'))).toBe(false)
    expect(fs.existsSync(path.join(extractDir, 'Astro', '.git'))).toBe(false)
    fs.rmSync(tmp, { recursive: true, force: true })
  })

  test('still enforces the entry limit on files that are extracted', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sdscc-'))
    const zipPath = path.join(tmp, 'many.zip')
    await makeZip(Array.from({ length: 6 }, (_, i) => ({ name: `p/f${i}.txt`, content: 'x' })), zipPath)
    await expect(extractZipSecure(zipPath, path.join(tmp, 'out'), { maxEntries: 5 })).rejects.toThrow('Archive has too many entries')
    fs.rmSync(tmp, { recursive: true, force: true })
  })
})
