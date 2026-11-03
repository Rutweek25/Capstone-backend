'use strict'
/**
 * SDSCC v2 — optional npm-registry metadata enrichment.
 * Older lockfiles (v1, and many v2) do not record the "license" of each package, which made v1
 * report UNKNOWN for almost everything. When enabled, the licence (and publisher, used as the
 * NTIA "supplier") is read from the registry's version manifest GET /<name>/<version>.
 */
const fs = require('fs')

class NpmRegistryMetadata {
  constructor(opts = {}) {
    this.base = (opts.baseUrl || 'https://registry.npmjs.org').replace(/\/$/, '')
    this.http = opts.http || require('axios')
    this.concurrency = opts.concurrency || 16
    this.timeoutMs = opts.timeoutMs || 15000
    this.cacheFile = opts.cacheFile || null
    this.cache = new Map()
    if (this.cacheFile && fs.existsSync(this.cacheFile)) {
      try { this.cache = new Map(Object.entries(JSON.parse(fs.readFileSync(this.cacheFile, 'utf8')))) } catch (e) { /* ignore corrupt cache */ }
    }
  }

  url(name, version) { return `${this.base}/${name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name)}/${encodeURIComponent(version)}` }

  async fetchOne(name, version) {
    const key = `${name}@${version}`
    if (this.cache.has(key)) return this.cache.get(key)
    let meta = null
    for (let attempt = 0; attempt < 3 && meta === null; attempt++) {
      try {
        const res = await this.http.get(this.url(name, version), { timeout: this.timeoutMs })
        const d = res.data || {}
        meta = { license: d.license !== undefined ? d.license : (d.licenses !== undefined ? d.licenses : null), publisher: (d._npmUser && d._npmUser.name) || null }
      } catch (err) {
        if (err.response && err.response.status === 404) meta = { license: null, publisher: null, notFound: true }
        else await new Promise(r => setTimeout(r, 300 * (attempt + 1)))
      }
    }
    if (meta) this.cache.set(key, meta)
    return meta
  }

  /** Fill missing licences in-place; returns {requested, enriched, failed}. */
  async enrich(nodes) {
    const todo = [...nodes].filter(n => n.version && !n.isWorkspace && !n.unresolved && (n.license === null || n.license === undefined))
    let i = 0; let enriched = 0; let failed = 0
    const worker = async () => {
      while (i < todo.length) {
        const n = todo[i++]
        const m = await this.fetchOne(n.name, n.version)
        if (!m) { failed++; continue }
        if (m.license !== null && m.license !== undefined) { n.license = m.license; n.licenseSource = 'registry'; enriched++ }
        if (m.publisher) n.publisher = m.publisher
      }
    }
    await Promise.all(Array.from({ length: Math.min(this.concurrency, todo.length) }, worker))
    return { requested: todo.length, enriched, failed }
  }

  save() { if (this.cacheFile) fs.writeFileSync(this.cacheFile, JSON.stringify(Object.fromEntries(this.cache))) }
}

module.exports = { NpmRegistryMetadata }
