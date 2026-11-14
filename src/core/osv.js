'use strict'
/**
 * SDSCC v2 — OSV vulnerability matching, normalisation and data providers.
 *
 * Two providers expose the same interface  query(components) -> Map(componentKey -> OSV records):
 *   OsvHttpProvider   api.osv.dev; POST /v1/querybatch returns only {id, modified} per hit, so
 *                     each distinct id is *hydrated* with GET /v1/vulns/{id} (cached, bounded
 *                     concurrency, retry with exponential back-off). v1 skipped hydration, which
 *                     is why every finding lost its severity, aliases and fixed versions.
 *   OsvLocalProvider  offline/air-gapped mirror of OSV JSON records (e.g. a pinned snapshot of
 *                     the GitHub Advisory Database), matched locally with the OSV range rules.
 */
const fs = require('fs')
const path = require('path')
const semver = require('semver')
const { scoreVector, qualitative } = require('./cvss')

// ---------------------------------------------------------------------------------------------
// Version comparison & OSV range evaluation (OSV schema, "Evaluation" section)

function cmp(a, b) {
  if (a === b) return 0
  if (a === '0') return -1
  if (b === '0') return 1
  const va = semver.valid(a, { loose: true }); const vb = semver.valid(b, { loose: true })
  if (va && vb) return semver.compare(va, vb, { loose: true })
  return String(a).localeCompare(String(b), undefined, { numeric: true })
}

function eventVersion(e) { return e.introduced ?? e.fixed ?? e.last_affected ?? e.limit }

/**
 * Evaluate one OSV range for version v.
 * @returns {{affected:boolean, fixed:string|null, lastAffected:string|null, introduced:string|null}}
 */
function evalRange(range, v) {
  const events = [...(range.events || [])].sort((x, y) => {
    const c = cmp(eventVersion(x), eventVersion(y))
    if (c !== 0) return c
    // at equal versions process "introduced" before the closing events
    const rank = e => (e.introduced !== undefined ? 0 : 1)
    return rank(x) - rank(y)
  })
  let affected = false
  let introduced = null
  for (const e of events) {
    if (e.introduced !== undefined && cmp(e.introduced, v) <= 0) { affected = true; introduced = e.introduced } else if (e.fixed !== undefined && cmp(e.fixed, v) <= 0) affected = false
    else if (e.last_affected !== undefined && cmp(e.last_affected, v) < 0) affected = false
  }
  if (!affected) return { affected: false, fixed: null, lastAffected: null, introduced: null }
  // first closing event above v defines the remediation boundary of the interval holding v
  let fixed = null; let lastAffected = null
  for (const e of events) {
    if (e.fixed !== undefined && cmp(e.fixed, v) > 0) { fixed = e.fixed; break }
    if (e.last_affected !== undefined && cmp(e.last_affected, v) >= 0) { lastAffected = e.last_affected; break }
    if (e.introduced !== undefined && cmp(e.introduced, v) > 0) break
  }
  return { affected: true, fixed, lastAffected, introduced }
}

/**
 * Affected intervals of package `name` in record `rec`:
 * [{introduced, fixed (exclusive) | null, lastAffected (inclusive) | null}], plus explicit versions.
 */
function affectedIntervals(rec, name, ecosystem = 'npm') {
  const intervals = []
  const versions = []
  for (const a of rec.affected || []) {
    const p = a.package || {}
    if (p.ecosystem !== ecosystem || p.name !== name) continue
    if (Array.isArray(a.versions)) versions.push(...a.versions)
    for (const rg of a.ranges || []) {
      if (rg.type !== 'ECOSYSTEM' && rg.type !== 'SEMVER') continue
      const events = [...(rg.events || [])].sort((x, y) => cmp(eventVersion(x), eventVersion(y)) || ((x.introduced !== undefined ? 0 : 1) - (y.introduced !== undefined ? 0 : 1)))
      let open = null
      for (const e of events) {
        if (e.introduced !== undefined) { if (!open) open = { introduced: e.introduced, fixed: null, lastAffected: null } } else if (open && (e.fixed !== undefined || e.last_affected !== undefined)) {
          if (e.fixed !== undefined) open.fixed = e.fixed
          else open.lastAffected = e.last_affected
          intervals.push(open); open = null
        }
      }
      if (open) intervals.push(open)
    }
  }
  return { intervals, versions }
}

function inIntervals(v, aff) {
  if (aff.versions.includes(v)) return true
  if (!semver.valid(v, { loose: true })) return false
  return aff.intervals.some(iv => cmp(iv.introduced, v) <= 0 && (iv.fixed ? cmp(v, iv.fixed) < 0 : iv.lastAffected ? cmp(v, iv.lastAffected) <= 0 : true))
}

/** Does OSV record `rec` affect npm package `name` at `version`? Returns match details or null. */
function matchRecord(rec, name, version, ecosystem = 'npm') {
  if (!version) return null
  const comparable = !!semver.valid(version, { loose: true })
  for (const a of rec.affected || []) {
    const p = a.package || {}
    if (p.ecosystem !== ecosystem || p.name !== name) continue
    if (Array.isArray(a.versions) && a.versions.includes(version)) {
      const r = comparable ? (a.ranges || []).map(rg => evalRange(rg, version)).find(x => x.affected) : null
      return { fixed: r ? r.fixed : null, lastAffected: r ? r.lastAffected : null, introduced: r ? r.introduced : null, via: 'versions' }
    }
    if (!comparable) continue // git/file/tarball versions cannot be placed on an ECOSYSTEM range
    for (const rg of a.ranges || []) {
      if (rg.type !== 'ECOSYSTEM' && rg.type !== 'SEMVER') continue
      const r = evalRange(rg, version)
      if (r.affected) return { ...r, via: rg.type }
    }
  }
  return null
}

// ---------------------------------------------------------------------------------------------
// Severity normalisation

const QUAL_MIDPOINT = { CRITICAL: 9.5, HIGH: 8.0, MODERATE: 5.5, MEDIUM: 5.5, LOW: 2.0 }

/**
 * Extract a numeric base score and qualitative severity.
 * Preference: CVSS v3.x vector > CVSS v4.0 > CVSS v2 > database_specific qualitative rating.
 */
function extractSeverity(rec) {
  const vectors = (rec.severity || []).filter(s => s && typeof s.score === 'string')
  const order = ['CVSS_V3', 'CVSS_V4', 'CVSS_V2']
  for (const type of order) {
    const s = vectors.find(x => x.type === type)
    if (!s) continue
    const sc = scoreVector(s.score)
    if (sc && typeof sc.base === 'number') {
      return { score: sc.base, version: sc.version, vector: s.score, severity: qualitative(sc.base, sc.version), source: type, imputed: false }
    }
  }
  const dbs = (rec.database_specific && rec.database_specific.severity) ||
    ((rec.affected || []).map(a => a.ecosystem_specific && a.ecosystem_specific.severity).find(Boolean))
  if (dbs) {
    const q = String(dbs).toUpperCase()
    const sev = q === 'MODERATE' ? 'MEDIUM' : q
    return { score: QUAL_MIDPOINT[q] ?? null, version: null, vector: null, severity: sev, source: 'database_specific', imputed: true }
  }
  return { score: null, version: null, vector: null, severity: 'UNKNOWN', source: null, imputed: true }
}

// ---------------------------------------------------------------------------------------------
// Alias clustering (union-find): GHSA-x and CVE-y describing the same flaw count once

function clusterAliases(records) {
  const parent = new Map()
  const find = x => { while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x) } return x }
  const add = x => { if (!parent.has(x)) parent.set(x, x) }
  const union = (a, b) => { add(a); add(b); const ra = find(a); const rb = find(b); if (ra !== rb) parent.set(ra < rb ? rb : ra, ra < rb ? ra : rb) }
  for (const r of records) { add(r.id); for (const al of r.aliases || []) union(r.id, al) }
  const clusters = new Map()
  for (const r of records) {
    const root = find(r.id)
    if (!clusters.has(root)) clusters.set(root, [])
    clusters.get(root).push(r)
  }
  return [...clusters.values()].map(group => {
    const ids = new Set(); for (const r of group) { ids.add(r.id); for (const a of r.aliases || []) ids.add(a) }
    const all = [...ids].sort()
    // GHSA first (the npm advisory), otherwise the id of an actual record of the cluster (never a bare alias)
    const canonical = all.find(i => i.startsWith('GHSA-')) || group.map(r => r.id).sort()[0]
    return { canonical, ids: all, records: group }
  })
}

// ---------------------------------------------------------------------------------------------
// Findings: component x vulnerability cluster

function toFinding(component, cluster) {
  // the most informative record of the cluster: measured (non-imputed) CVSS first, then highest score
  const scored = cluster.records.map(r => ({ r, sev: extractSeverity(r), m: matchRecord(r, component.name, component.version) }))
  scored.sort((a, b) => (Number(a.sev.imputed) - Number(b.sev.imputed)) || ((b.sev.score ?? -1) - (a.sev.score ?? -1)))
  const best = scored[0].r
  const bestSev = scored[0].sev
  const match = (scored.find(x => x.m) || {}).m || null
  const fixedEvents = scored.map(x => x.m && x.m.fixed).filter(Boolean)
  const fixed = fixedEvents.length ? fixedEvents.sort(cmp)[fixedEvents.length - 1] : null
  const cwes = [...new Set(cluster.records.flatMap(r => (r.database_specific && r.database_specific.cwe_ids) || []))]
  const aff = { intervals: [], versions: [] }
  for (const x of scored) { const a = affectedIntervals(x.r, component.name); aff.intervals.push(...a.intervals); aff.versions.push(...a.versions) }
  return {
    componentKey: component.key,
    packageName: component.name,
    packageVersion: component.version,
    vulnerabilityId: cluster.canonical,
    aliases: cluster.ids.filter(i => i !== cluster.canonical),
    summary: best.summary || '',
    details: best.details || '',
    severity: bestSev.severity,
    cvssScore: bestSev.score,
    cvssVersion: bestSev.version,
    severityVector: bestSev.vector,
    severitySource: bestSev.source,
    severityImputed: bestSev.imputed,
    malicious: cluster.ids.some(i => i.startsWith('MAL-')),
    cwes,
    fixedVersion: fixed,
    lastAffectedVersion: match ? match.lastAffected : null,
    introducedVersion: match ? match.introduced : null,
    fixAvailable: !!fixed,
    affectedRanges: aff.intervals,
    affectedVersions: [...new Set(aff.versions)].slice(0, 200),
    references: (best.references || []).slice(0, 20),
    published: best.published || null,
    modified: best.modified || null,
    source: best.id.startsWith('GHSA-') ? 'OSV/GHSA' : 'OSV'
  }
}

// ---------------------------------------------------------------------------------------------
// Providers

class OsvLocalProvider {
  /** @param {object} opts {records: {id: rec}} or {file: path to JSON {records}} or {dir: folder of *.json} */
  constructor(opts = {}) {
    let records = opts.records
    if (!records && opts.file) records = JSON.parse(fs.readFileSync(opts.file, 'utf8')).records
    if (!records && opts.dir) {
      records = {}
      const walk = d => {
        for (const e of fs.readdirSync(d, { withFileTypes: true })) {
          const f = path.join(d, e.name)
          if (e.isDirectory()) walk(f)
          else if (e.name.endsWith('.json')) { try { const r = JSON.parse(fs.readFileSync(f, 'utf8')); if (r.id) records[r.id] = r } catch (err) { /* skip */ } }
        }
      }
      walk(opts.dir)
    }
    this.name = 'osv-local'
    this.byPackage = new Map()
    for (const r of Object.values(records || {})) {
      if (r.withdrawn) continue
      for (const a of r.affected || []) {
        const p = a.package || {}
        if (p.ecosystem !== 'npm') continue
        if (!this.byPackage.has(p.name)) this.byPackage.set(p.name, [])
        const list = this.byPackage.get(p.name)
        if (!list.includes(r)) list.push(r)
      }
    }
  }

  async query(components) {
    const out = new Map()
    for (const c of components) {
      if (!c.version) continue
      const hits = (this.byPackage.get(c.name) || []).filter(r => matchRecord(r, c.name, c.version))
      if (hits.length) out.set(c.key, hits)
    }
    return { results: out, complete: true, errors: [] }
  }
}

class OsvHttpProvider {
  /**
   * @param {object} opts {baseUrl, http (axios-like: post/get), batchSize<=1000, concurrency, retries, timeoutMs, cache: Map}
   */
  constructor(opts = {}) {
    this.name = 'osv-api'
    this.baseUrl = (opts.baseUrl || process.env.OSV_API_URL || 'https://api.osv.dev').replace(/\/$/, '')
    this.http = opts.http || require('axios')
    this.batchSize = Math.min(opts.batchSize || 1000, 1000)
    this.concurrency = opts.concurrency || 8
    this.retries = opts.retries ?? 3
    this.timeoutMs = opts.timeoutMs || 20000
    this.cache = opts.cache || new Map()
    this.sleep = opts.sleep || (ms => new Promise(r => setTimeout(r, ms)))
  }

  async withRetry(fn) {
    let lastErr
    for (let attempt = 0; attempt <= this.retries; attempt++) {
      try { return await fn() } catch (err) {
        lastErr = err
        const status = err.response && err.response.status
        if (status && status < 500 && status !== 429) break
        await this.sleep(Math.min(8000, 250 * 2 ** attempt))
      }
    }
    throw lastErr
  }

  async hydrate(id) {
    if (this.cache.has(id)) return this.cache.get(id)
    const res = await this.withRetry(() => this.http.get(`${this.baseUrl}/v1/vulns/${encodeURIComponent(id)}`, { timeout: this.timeoutMs }))
    this.cache.set(id, res.data)
    return res.data
  }

  async query(components) {
    const queryable = components.filter(c => c.version)
    const hitsByKey = new Map()
    const errors = []
    for (let i = 0; i < queryable.length; i += this.batchSize) {
      const chunk = queryable.slice(i, i + this.batchSize)
      const body = { queries: chunk.map(c => ({ package: { name: c.name, ecosystem: 'npm' }, version: c.version })) }
      let res
      try {
        res = await this.withRetry(() => this.http.post(`${this.baseUrl}/v1/querybatch`, body, { timeout: this.timeoutMs }))
      } catch (err) {
        errors.push({ stage: 'querybatch', from: i, size: chunk.length, message: err.message })
        continue
      }
      const results = (res.data && res.data.results) || []
      for (let j = 0; j < chunk.length; j++) {
        const r = results[j] || {}
        // the public API returns only {id, modified}; if a server inlines full records, use them
        for (const v of r.vulns || []) if (v && v.id && Object.keys(v).some(k => k !== 'id' && k !== 'modified') && !this.cache.has(v.id)) this.cache.set(v.id, v)
        let ids = (r.vulns || []).map(v => v.id)
        let token = r.next_page_token
        while (token) { // paginated result for a single query
          try {
            const page = await this.withRetry(() => this.http.post(`${this.baseUrl}/v1/query`, { ...body.queries[j], page_token: token }, { timeout: this.timeoutMs }))
            ids = ids.concat((page.data.vulns || []).map(v => v.id))
            token = page.data.next_page_token
          } catch (err) { errors.push({ stage: 'page', message: err.message }); token = null }
        }
        if (ids.length) hitsByKey.set(chunk[j].key, [...new Set(ids)])
      }
    }
    // hydrate distinct ids with bounded concurrency
    const distinct = [...new Set([...hitsByKey.values()].flat())]
    const records = new Map()
    let next = 0
    const worker = async () => {
      while (next < distinct.length) {
        const id = distinct[next++]
        try { records.set(id, await this.hydrate(id)) } catch (err) { errors.push({ stage: 'hydrate', id, message: err.message }) }
      }
    }
    await Promise.all(Array.from({ length: Math.min(this.concurrency, distinct.length) }, worker))
    const out = new Map()
    for (const [key, ids] of hitsByKey) out.set(key, ids.map(id => records.get(id)).filter(Boolean))
    return { results: out, complete: errors.length === 0, errors }
  }
}

/**
 * Query a provider and turn raw OSV records into de-duplicated findings.
 * @returns {{findings:object[], complete:boolean, errors:object[], provider:string}}
 */
async function scanComponents(components, provider) {
  const list = components.filter(c => !c.isWorkspace)
  const { results, complete, errors } = await provider.query(list)
  const byKey = new Map(list.map(c => [c.key, c]))
  const findings = []
  for (const [key, recs] of results) {
    const c = byKey.get(key)
    if (!c) continue
    for (const cl of clusterAliases(recs)) findings.push(toFinding(c, cl))
  }
  findings.sort((a, b) => (a.packageName + a.vulnerabilityId).localeCompare(b.packageName + b.vulnerabilityId))
  return { findings, complete, errors, provider: provider.name }
}

module.exports = {
  cmp, evalRange, matchRecord, affectedIntervals, inIntervals, extractSeverity, clusterAliases, toFinding, scanComponents,
  OsvLocalProvider, OsvHttpProvider, QUAL_MIDPOINT
}
