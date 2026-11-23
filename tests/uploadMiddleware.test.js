/**
 * Regression test for the ZIP upload middleware after the multer 1.4.5-lts.2 -> 2.x upgrade
 * (multer 1.x is affected by several GHSA denial-of-service advisories; npm audit does not
 * report them because 1.4.5-lts.2 is a semver pre-release, SDSCC does).
 * Runs without MongoDB: the middleware is mounted on a minimal Express app.
 */
const fs = require('fs')
const path = require('path')
const express = require('express')
const request = require('supertest')
const upload = require('../src/middleware/uploadMiddleware')

const uploadDir = path.join(__dirname, '../uploads')

function app() {
  const a = express()
  a.post('/upload', upload.single('file'), (req, res) => res.json({ saved: path.basename(req.file.path), size: req.file.size }))
  a.use((err, req, res, next) => res.status(400).json({ code: err.code || null, message: err.message }))
  return a
}

describe('uploadMiddleware (multer 2.x)', () => {
  const created = []
  afterAll(() => { for (const f of created) fs.rmSync(path.join(uploadDir, f), { force: true }) })

  // Regression: uploads/ is git-ignored, so a fresh clone (or a ZIP without runtime folders) has
  // none, and multer does not create a destination returned by a function. Every upload then
  // failed with "ENOENT: no such file or directory, open '.../backend/uploads/<id>-Astro.zip'".
  test('creates the uploads folder when it does not exist', async () => {
    const aside = `${uploadDir}.aside-${process.pid}`
    const existed = fs.existsSync(uploadDir)
    if (existed) fs.renameSync(uploadDir, aside)
    try {
      const res = await request(app()).post('/upload').attach('file', Buffer.from('PK\u0003\u0004demo'), { filename: 'Astro.zip', contentType: 'application/zip' })
      expect(res.body.message).toBeUndefined()
      expect(res.status).toBe(200)
      expect(fs.existsSync(path.join(uploadDir, res.body.saved))).toBe(true)
    } finally {
      fs.rmSync(uploadDir, { recursive: true, force: true })
      if (existed) fs.renameSync(aside, uploadDir)
    }
  })

  test('accepts a .zip file and stores it under a random prefix', async () => {
    const res = await request(app()).post('/upload').attach('file', Buffer.from('PK\u0003\u0004demo'), { filename: 'project.zip', contentType: 'application/zip' })
    expect(res.status).toBe(200)
    expect(res.body.saved).toMatch(/^[0-9a-f]{16}-project\.zip$/)
    created.push(res.body.saved)
    expect(fs.existsSync(path.join(uploadDir, res.body.saved))).toBe(true)
  })

  test('rejects non-ZIP files', async () => {
    const res = await request(app()).post('/upload').attach('file', Buffer.from('hello'), { filename: 'notes.txt', contentType: 'text/plain' })
    expect(res.status).toBe(400)
    expect(res.body.message).toBe('Only ZIP files are allowed')
  })

  test('enforces the 50 MB size limit', async () => {
    const big = Buffer.alloc(50 * 1024 * 1024 + 1, 0)
    const res = await request(app()).post('/upload').attach('file', big, { filename: 'big.zip', contentType: 'application/zip' })
    expect(res.status).toBe(400)
    expect(res.body.code).toBe('LIMIT_FILE_SIZE')
  })
})
