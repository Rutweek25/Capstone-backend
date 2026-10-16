const unzipper = require('unzipper')
const path = require('path')
const fs = require('fs')

const DEFAULT_MAX_TOTAL_SIZE = 200 * 1024 * 1024 // 200 MB uncompressed
const DEFAULT_MAX_ENTRIES = 10000

async function ensureDir(dir) {
  await fs.promises.mkdir(dir, { recursive: true })
}

function isPathInside(parent, child) {
  const relative = path.relative(parent, child)
  return !!relative && !relative.startsWith('..') && !path.isAbsolute(relative)
}

async function extractZipSecure(zipPath, destDir, options = {}) {
  const maxTotalSize = options.maxTotalSize || DEFAULT_MAX_TOTAL_SIZE
  const maxEntries = options.maxEntries || DEFAULT_MAX_ENTRIES

  await ensureDir(destDir)

  const directory = await unzipper.Open.file(zipPath)
  let totalSize = 0
  let entryCount = 0

  for (const entry of directory.files) {
    entryCount++
    if (entryCount > maxEntries) throw new Error('Archive has too many entries')

    let entryPath = entry.path.replace(/\\/g, '/')
    // Prevent drive-letter paths (e.g. C:/) and UNC network paths
    if (/^[a-zA-Z]:/.test(entryPath) || entryPath.startsWith('//')) {
      throw new Error('Archive contains absolute paths')
    }
    // Strip leading relative/root slashes safely
    entryPath = entryPath.replace(/^(\.\/|\/)+/, '')

    const normalizedTarget = path.normalize(path.join(destDir, entryPath))

    // Ensure the target is inside destDir
    const destResolved = path.resolve(destDir)
    const targetResolved = path.resolve(normalizedTarget)
    if (!targetResolved.startsWith(destResolved + path.sep) && targetResolved !== destResolved) {
      throw new Error('Archive entry attempts path traversal')
    }

    if (entry.type === 'Directory' || entryPath.endsWith('/')) {
      await ensureDir(targetResolved)
      continue
    }

    // Stream file and count size
    await ensureDir(path.dirname(targetResolved))
    await new Promise((resolve, reject) => {
      const writeStream = fs.createWriteStream(targetResolved, { mode: 0o600 })
      entry.stream()
        .on('data', (chunk) => {
          totalSize += chunk.length
          if (totalSize > maxTotalSize) {
            writeStream.destroy()
            reject(new Error('Archive uncompressed size exceeds limit'))
          }
        })
        .on('error', (err) => reject(err))
        .pipe(writeStream)
        .on('finish', resolve)
        .on('error', reject)
    })
  }

  return { extracted: true, entries: entryCount, totalSize }
}

module.exports = { extractZipSecure }
