'use strict'
/**
 * SDSCC v2 — policy-as-code engine over the verdict lattice  PASS ⊑ REVIEW ⊑ FAIL.
 *
 * A rule selects a collection (findings | licenses | components), filters it with `where`,
 * aggregates (count | max | sum) a non-negative field and compares the value with a threshold;
 * if the comparison holds the rule yields its verdict, otherwise PASS. Scalar rules test the
 * SBOM quality / integrity and the completeness of the evidence.
 *
 * The overall verdict is the lattice join (max) of all rule verdicts, hence it is independent
 * of rule order (commutative, associative, idempotent) and — for collection rules with
 * count/max/sum and ">"/">=" — monotone: adding findings can never improve a verdict.
 * Missing evidence is never read as PASS (fail-closed): v1 reported COMPLIANT when the OSV
 * service was unreachable and returned fabricated "PASSED" results when the database was down.
 */

const RANK = { PASS: 0, REVIEW: 1, FAIL: 2 }
const join = (a, b) => (RANK[a] >= RANK[b] ? a : b)

const DEFAULT_RULES = [
  { id: 'SEC-001', category: 'SECURITY', description: 'No finding with CRITICAL contextual risk', target: 'findings', where: { riskLevel: 'CRITICAL' }, aggregate: 'count', op: '>', threshold: 0, verdict: 'FAIL' },
  { id: 'SEC-002', category: 'SECURITY', description: 'No known-malicious package (OSV MAL-*)', target: 'findings', where: { malicious: true }, aggregate: 'count', op: '>', threshold: 0, verdict: 'FAIL' },
  { id: 'SEC-003', category: 'SECURITY', description: 'HIGH contextual risk requires review', target: 'findings', where: { riskLevel: 'HIGH' }, aggregate: 'count', op: '>', threshold: 0, verdict: 'REVIEW' },
  { id: 'SEC-004', category: 'SECURITY', description: 'Runtime findings with imputed (unknown) severity require review', target: 'findings', where: { severityImputed: true, scope: { in: ['prod', 'peer', 'optional'] } }, aggregate: 'count', op: '>', threshold: 0, verdict: 'REVIEW' },
  { id: 'LIC-001', category: 'LICENSE', description: 'No licence incompatible with the project licence / distribution model', target: 'licenses', where: { verdict: 'FAIL' }, aggregate: 'count', op: '>', threshold: 0, verdict: 'FAIL' },
  { id: 'LIC-002', category: 'LICENSE', description: 'Weak-copyleft, unclassified or unknown runtime licences require review', target: 'licenses', where: { verdict: 'REVIEW' }, aggregate: 'count', op: '>', threshold: 0, verdict: 'REVIEW' },
  { id: 'SBOM-001', category: 'SBOM', description: 'SBOM quality must be at least 60', target: 'sbom', field: 'score', op: '<', threshold: 60, verdict: 'FAIL' },
  { id: 'SBOM-002', category: 'SBOM', description: 'SBOM quality below 90 requires review', target: 'sbom', field: 'score', op: '<', threshold: 90, verdict: 'REVIEW' },
  { id: 'SBOM-003', category: 'SBOM', description: 'SBOM signature must verify', target: 'sbom', field: 'integrityFailed', op: '==', threshold: 1, verdict: 'FAIL' },
  { id: 'EVD-001', category: 'EVIDENCE', description: 'All analysis stages must complete (fail-closed)', target: 'evidence', field: 'incompleteStages', op: '>', threshold: 0, verdict: 'REVIEW' }
]

function matches(item, where = {}) {
  for (const [field, cond] of Object.entries(where)) {
    const v = item[field]
    if (cond && typeof cond === 'object' && !Array.isArray(cond)) {
      if ('in' in cond && !cond.in.includes(v)) return false
      if ('gte' in cond && !(v >= cond.gte)) return false
      if ('gt' in cond && !(v > cond.gt)) return false
      if ('lte' in cond && !(v <= cond.lte)) return false
      if ('lt' in cond && !(v < cond.lt)) return false
      if ('ne' in cond && v === cond.ne) return false
    } else if (v !== cond) return false
  }
  return true
}

function compare(value, op, threshold) {
  switch (op) {
    case '>': return value > threshold
    case '>=': return value >= threshold
    case '<': return value < threshold
    case '<=': return value <= threshold
    case '==': return value === threshold
    default: throw new Error('Unsupported operator ' + op)
  }
}

/** Merge organisation rules (Policy documents) over the defaults; same id overrides. */
function mergeRules(customPolicies = []) {
  const byId = new Map(DEFAULT_RULES.map(r => [r.id, r]))
  for (const p of customPolicies) {
    if (!p || p.enabled === false) continue
    const rules = Array.isArray(p.rules) ? p.rules : (p.rules && Array.isArray(p.rules.rules) ? p.rules.rules : [])
    for (const r of rules) {
      if (!r || !r.id) continue
      if (r.enabled === false) { byId.delete(r.id); continue }
      byId.set(r.id, { category: p.category || r.category || 'COMPLIANCE', ...r })
    }
  }
  return [...byId.values()]
}

/**
 * @param ctx {findings, licenses, components, sbom:{score, integrityFailed}, evidence:{incompleteStages}}
 */
function evaluate(ctx, rules = DEFAULT_RULES) {
  const trace = []
  let overall = 'PASS'
  const cats = {}
  for (const r of rules) {
    let value
    let matched = null
    if (['findings', 'licenses', 'components'].includes(r.target)) {
      const items = (ctx[r.target] || []).filter(x => matches(x, r.where))
      matched = items.length
      const agg = r.aggregate || 'count'
      if (agg === 'count') value = items.length
      else if (agg === 'max') value = items.reduce((a, x) => Math.max(a, Number(x[r.field]) || 0), 0)
      else if (agg === 'sum') value = items.reduce((a, x) => a + (Number(x[r.field]) || 0), 0)
      else throw new Error('Unsupported aggregate ' + agg)
    } else {
      const src = ctx[r.target]
      value = src ? src[r.field] : undefined
      if (value === undefined || value === null) {
        // fail-closed: missing evidence for a scalar rule can never yield PASS
        const v = r.target === 'evidence' ? 'PASS' : 'REVIEW'
        trace.push({ ruleId: r.id, category: r.category, verdict: v, value: null, threshold: r.threshold, note: 'evidence unavailable' })
        overall = join(overall, v)
        cats[r.category] = join(cats[r.category] || 'PASS', v)
        continue
      }
    }
    const fired = compare(value, r.op, r.threshold)
    const v = fired ? r.verdict : 'PASS'
    trace.push({ ruleId: r.id, category: r.category, description: r.description, verdict: v, value, op: r.op, threshold: r.threshold, matched })
    overall = join(overall, v)
    cats[r.category] = join(cats[r.category] || 'PASS', v)
  }
  const reasonOf = cat => trace.filter(t => t.category === cat && t.verdict !== 'PASS').map(t => `${t.ruleId}: ${t.description || ''} (value ${t.value})`).join('; ') || 'All rules passed'
  return {
    overall,
    policies: {
      security: { result: cats.SECURITY || 'PASS', reason: reasonOf('SECURITY') },
      license: { result: cats.LICENSE || 'PASS', reason: reasonOf('LICENSE') },
      sbom: { result: cats.SBOM || 'PASS', reason: reasonOf('SBOM') },
      evidence: { result: cats.EVIDENCE || 'PASS', reason: reasonOf('EVIDENCE') }
    },
    trace
  }
}

function complianceStatus(policyResult, evidenceIncomplete) {
  if (evidenceIncomplete) return 'ANALYSIS_INCOMPLETE'
  return { FAIL: 'NON_COMPLIANT', REVIEW: 'REVIEW_REQUIRED', PASS: 'COMPLIANT' }[policyResult.overall]
}

module.exports = { DEFAULT_RULES, RANK, join, matches, evaluate, mergeRules, complianceStatus }
