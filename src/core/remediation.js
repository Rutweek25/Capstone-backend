'use strict'
/**
 * SDSCC v2 — remediation planning.
 *
 * 1. Minimal safe version (MSV): the smallest version >= the installed one that lies outside
 *    the affected intervals of *every* advisory on the component, found by fixed-point
 *    iteration over interval upper bounds (proof of minimality in the paper, Theorem 2).
 * 2. Upgrade class: patch / minor / major and whether the jump leaves the caret range of the
 *    installed version (breaking under npm semver conventions, including 0.x rules).
 * 3. Fixability class from the dependency graph:
 *      LOCK_REFRESH  every parent's declared range admits the MSV (regenerate the lockfile)
 *      DIRECT_BUMP   a direct dependency whose manifest range excludes the MSV
 *      OVERRIDE      some intermediate package pins a range that excludes the MSV
 *                    (upgrade that parent or add an npm "overrides" entry)
 *      NO_FIX        some advisory has no fixed release
 * 4. A plan ordered by risk reduction per unit of effort, with its cumulative curve.
 */
const semver = require('semver')
const { cmp, inIntervals } = require('./osv')
const { ROOT_KEY } = require('./lockfileGraph')

const EFFORT = { LOCK_REFRESH: 1, DIRECT_BUMP: 2, OVERRIDE: 3, MANUAL: 3, NO_FIX: 5 }

function minimalSafeVersion(current, findings) {
  if (!semver.valid(current, { loose: true })) return { version: null, reason: 'installed version is not semver' }
  let cand = current
  // every iteration leaves at least one affected interval for good (the candidate strictly
  // increases past its upper bound), so |intervals| + 1 iterations always suffice
  const bound = findings.reduce((a, f) => a + (f.affectedRanges || []).length, 0) + 1
  for (let iter = 0; iter <= bound; iter++) {
    const blocking = findings.filter(f => inIntervals(cand, { intervals: f.affectedRanges || [], versions: f.affectedVersions || [] }))
    if (!blocking.length) return { version: cand, iterations: iter }
    let next = null
    for (const f of blocking) {
      const iv = (f.affectedRanges || []).find(r => cmp(r.introduced, cand) <= 0 && (r.fixed ? cmp(cand, r.fixed) < 0 : r.lastAffected ? cmp(cand, r.lastAffected) <= 0 : true))
      if (!iv || !iv.fixed) return { version: null, reason: `no fixed release for ${f.vulnerabilityId}` }
      if (next === null || cmp(iv.fixed, next) > 0) next = iv.fixed
    }
    if (cmp(next, cand) <= 0) return { version: null, reason: 'non-increasing fix sequence' }
    cand = next
  }
  return { version: null, reason: 'iteration bound exceeded' }
}

function upgradeType(from, to) {
  try { return semver.diff(from, to) || 'none' } catch (e) { return 'unknown' }
}

function isBreaking(from, to) {
  try { return !semver.satisfies(to, '^' + semver.clean(from, { loose: true }), { includePrerelease: true }) } catch (e) { return true }
}

/** Normalise an npm dependency spec to a semver range, or null when not a registry range. */
function specRange(spec) {
  if (spec == null) return null
  let s = String(spec).trim()
  const alias = /^npm:(?:@[^/]+\/)?[^@]+@(.+)$/.exec(s)
  if (alias) s = alias[1]
  if (s === '' || s === 'latest' || s === '*' || s === 'x') return '*'
  if (/^(git(\+|:|@)|github:|gitlab:|bitbucket:|gist:|file:|link:|workspace:|https?:|\.{1,2}\/|\/|~\/)/.test(s) || /^[^@/\s~^<>=|]+\/[^@/\s]+$/.test(s)) return null
  return semver.validRange(s, { loose: true }) ? s : null
}

/**
 * Step 1 (before risk scoring): fixes per vulnerable component.
 * @returns Map(componentKey -> fix entry)
 */
function computeFixes(findings, graph) {
  const byComp = new Map()
  for (const f of findings) {
    if (!byComp.has(f.componentKey)) byComp.set(f.componentKey, [])
    byComp.get(f.componentKey).push(f)
  }
  const incoming = new Map()
  for (const e of graph.edges) {
    if (!incoming.has(e.to)) incoming.set(e.to, [])
    incoming.get(e.to).push(e)
  }
  const fixes = new Map()
  for (const [key, fs] of byComp) {
    const c = graph.nodes.get(key)
    const msv = minimalSafeVersion(c.version, fs)
    let fixability; let blockers = []
    let breaking = false; let type = null
    if (!msv.version) fixability = 'NO_FIX'
    else {
      type = upgradeType(c.version, msv.version)
      breaking = isBreaking(c.version, msv.version)
      const parents = incoming.get(key) || []
      const unknownSpecs = parents.filter(e => specRange(e.spec) === null)
      blockers = parents.filter(e => { const r = specRange(e.spec); return r !== null && !semver.satisfies(msv.version, r, { includePrerelease: true, loose: true }) })
      if (unknownSpecs.length && !blockers.length) fixability = 'MANUAL'
      else if (!blockers.length) fixability = 'LOCK_REFRESH'
      else if (blockers.every(e => e.from === ROOT_KEY)) fixability = 'DIRECT_BUMP'
      else fixability = 'OVERRIDE'
    }
    fixes.set(key, {
      componentKey: key, packageName: c.name, currentVersion: c.version, isDirect: c.isDirect, scope: c.scope,
      safeVersion: msv.version, reason: msv.reason || null, upgradeType: type, breaking, fixability,
      blockingParents: blockers.map(e => ({ from: e.from, spec: e.spec })),
      findings: fs.map(f => f.vulnerabilityId),
      effort: EFFORT[fixability] + (breaking ? 1 : 0),
      overrides: fixability === 'OVERRIDE' && msv.version ? { [c.name]: msv.version } : null
    })
  }
  return fixes
}

/**
 * Step 2 (after scoring): order actions by remediation priority per unit of effort and
 * report the cumulative share of fixable contextual risk removed after k actions.
 */
function buildPlan(scored, fixes) {
  const sum = new Map()
  for (const f of scored) {
    const s = sum.get(f.componentKey) || { risk: 0, rp: 0 }
    s.risk += f.riskScore; s.rp += f.remediationPriority
    sum.set(f.componentKey, s)
  }
  const entries = [...fixes.values()].map(fx => {
    const s = sum.get(fx.componentKey) || { risk: 0, rp: 0 }
    return { ...fx, riskReduction: Math.round(s.risk * 10) / 10, priority: Math.round(s.rp * 10) / 10, ratio: s.rp / fx.effort }
  })
  entries.sort((a, b) => b.ratio - a.ratio || b.riskReduction - a.riskReduction || a.componentKey.localeCompare(b.componentKey))
  const total = entries.reduce((a, e) => a + (e.safeVersion ? e.riskReduction : 0), 0)
  let acc = 0
  const curve = entries.map((e, i) => { if (e.safeVersion) acc += e.riskReduction; return { step: i + 1, cumulativeRiskReduction: total ? acc / total : 0 } })
  return { entries, curve, fixableRiskTotal: Math.round(total * 10) / 10 }
}

module.exports = { minimalSafeVersion, upgradeType, isBreaking, specRange, computeFixes, buildPlan, EFFORT }
