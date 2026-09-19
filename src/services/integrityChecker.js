const fs = require('fs')
const crypto = require('crypto')

function computeSha256(filePath) {
  const data = fs.readFileSync(filePath)
  return crypto.createHash('sha256').update(data).digest('hex')
}

module.exports = { computeSha256 }
