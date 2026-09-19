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
})
