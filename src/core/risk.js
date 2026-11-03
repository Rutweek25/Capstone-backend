'use strict'
/**
 * SDSCC v2 — Contextual Security Risk (CSR) and Remediation Priority (RP).
 *
 * For a finding f = (vulnerability v, component c):
 *
 *   s_f   CVSS base score in [0,10] (computed from the vector; band midpoint if only a
 *         qualitative rating exists; flagged as imputed)
 *   ε(c)  exposure in (0,1]:
 *           ε(c) = min{ 1, ω(scope_c) · [φ + (1-φ)·δ^(d_c - 1)] · min(1 + η·log10 π_c, γ) }
 *         with d_c the shortest dependency depth, π_c the number of root paths
 *   CSR_f = 10 · s_f · ε(c)                                   ∈ [0,100]
 *   RP_f  = CSR_f · (1 + θ·a_f),  a_f ∈ {1 non-breaking fix, ½ breaking fix, 0 no fix}
 *
 * Properties (proved in the paper): range; monotone in severity and in exposure;
 * calibrated at the root (direct production dependency: CSR = 10·CVSS, so CSR bands equal
 * CVSS bands); bounded attenuation (CSR ≥ 10·ω·φ·s: runtime findings at most one qualitative
 * band below CVSS, build-time findings at most two); severity dominance within a scope;
 * licence status does not leak into security risk (v1 mixed them).
 */

// Runtime scopes (prod, peer, optional: installed and loadable at run time) keep full weight;
// build-time scopes (dev, devOptional) are attenuated. With φ = 0.8 this yields the bounded-
// attenuation guarantees: runtime findings lose at most one CVSS band (ω·φ = 0.8 ≥ 7/9),
// build-time findings at most two (ω_dev·φ = 0.48 ≥ 4/9 keeps every CVSS-critical dev finding at
// MEDIUM or above). Symbols follow the paper (Section V-D).
const DEFAULT_PARAMS = Object.freeze({
  scopeWeight: Object.freeze({ prod: 1.0, peer: 1.0, optional: 1.0, devOptional: 0.6, dev: 0.6 }),
  depthDecay: 0.85, // δ
  depthFloor: 0.8, // φ
  multiplicity: 0.05, // η
  multiplicityCap: 1.2, // γ
  imputedUnknownScore: 5.5, // used when an advisory carries no severity at all
  actionabilityBoost: 0.2 // θ
})

function band(score) {
  if (score == null) return 'UNKNOWN'
  if (score >= 90) return 'CRITICAL'
  if (score >= 70) return 'HIGH'
  if (score >= 40) return 'MEDIUM'
  if (score > 0) return 'LOW'
  return 'NONE'
}

function exposure(component, metric, p = DEFAULT_PARAMS) {
  const w = p.scopeWeight[component.scope] ?? 1
  const d = metric && metric.depth != null ? Math.max(1, metric.depth) : 1
  const depthTerm = p.depthFloor + (1 - p.depthFloor) * Math.pow(p.depthDecay, d - 1)
  const lp = metric && metric.log10Paths != null ? metric.log10Paths : 0
  const mult = Math.min(1 + p.multiplicity * lp, p.multiplicityCap)
  return { value: Math.min(1, w * depthTerm * mult), scopeWeight: w, depthTerm, multiplicityTerm: mult, depth: d }
}

function actionability(rem) {
  if (!rem || !rem.safeVersion) return 0
  return rem.breaking ? 0.5 : 1
}

/**
 * Score findings.
 * @param findings  scanComponents() findings
 * @param components Map(key -> graph node)
 * @param metrics    Map(key -> computeMetrics perNode)
 * @param remediationByKey Map(componentKey -> remediation entry) (optional)
 */
function scoreFindings(findings, components, metrics, remediationByKey = new Map(), params = DEFAULT_PARAMS) {
  return findings.map(f => {
    const c = components.get(f.componentKey)
    const m = metrics.get(f.componentKey)
    const s = typeof f.cvssScore === 'number' ? f.cvssScore : params.imputedUnknownScore
    const e = exposure(c, m, params)
    const csr = Math.round(10 * s * e.value * 10) / 10
    const rem = remediationByKey.get(f.componentKey)
    const a = actionability(rem)
    const rp = Math.round(csr * (1 + params.actionabilityBoost * a) * 10) / 10
    const reasons = [
      `CVSS ${f.cvssVersion ? 'v' + f.cvssVersion + ' ' : ''}base score ${typeof f.cvssScore === 'number' ? f.cvssScore : 'unavailable (imputed ' + s + ')'} (${f.severity}).`,
      `Scope ${c.scope} (weight ${e.scopeWeight}); shortest depth ${e.depth}; ${m && m.pathCount != null ? m.pathCount.toString() : '?'} root path(s).`,
      `Exposure factor ${e.value.toFixed(3)} -> contextual risk ${csr}.`,
      rem && rem.safeVersion ? `Fix: upgrade to ${rem.safeVersion} (${rem.upgradeType}${rem.breaking ? ', breaking' : ''}, ${rem.fixability}).` : 'No fixed version is published for at least one advisory.'
    ]
    return {
      ...f,
      scope: c.scope,
      depth: m ? m.depth : null,
      pathCount: m && m.pathCount != null ? m.pathCount.toString() : null,
      introducers: m ? m.introducers : [],
      exposure: Math.round(e.value * 1000) / 1000,
      riskScore: csr,
      riskLevel: band(csr),
      cvssBand: band(10 * s),
      remediationPriority: rp,
      actionability: a,
      reasons,
      modelVersion: 'CSR-2.0'
    }
  })
}

/** Project-level aggregation: monotone in the set of findings (v1 used the mean, which is not). */
function aggregate(scored) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, NONE: 0, UNKNOWN: 0 }
  let max = 0; let mass = 0
  for (const f of scored) { counts[f.riskLevel]++; max = Math.max(max, f.riskScore); mass += f.riskScore / 100 }
  return {
    findings: scored.length,
    counts,
    projectRiskIndex: max,
    projectRiskLevel: band(max),
    riskMass: Math.round(mass * 100) / 100,
    meanRiskScore: scored.length ? Math.round(scored.reduce((a, f) => a + f.riskScore, 0) / scored.length * 10) / 10 : 0
  }
}

// ---------------------------------------------------------------------------------------------
// v1 model, reproduced verbatim for ablation/comparison (services/riskAnalyzer.js, SDSCC v1)

const V1 = {
  weights: { severity: 0.5, context: 0.2, fix: 0.15, license: 0.15 },
  severity(f) {
    if (typeof f.cvssScore === 'number') return Math.max(0, Math.min(100, (f.cvssScore / 10) * 100))
    return ({ CRITICAL: 100, HIGH: 80, MEDIUM: 60, LOW: 30, UNKNOWN: 0 })[(f.severity || 'UNKNOWN').toUpperCase()] || 0
  },
  context(isDirect, pathCount) {
    const base = isDirect ? 80 : 50
    const boost = Math.min(10, Math.max(0, (pathCount - 1) * 5))
    return Math.min(100, base + boost)
  },
  level(score) { return score >= 90 ? 'CRITICAL' : score >= 70 ? 'HIGH' : score >= 40 ? 'MEDIUM' : score >= 1 ? 'LOW' : 'UNKNOWN' }
}
function v1Score({ cvssScore, severity, isDirect, pathCount, fixAvailable, licenseStatus }) {
  const S = V1.severity({ cvssScore, severity })
  const C = V1.context(isDirect, pathCount)
  const F = fixAvailable ? 100 : 0
  const L = ({ APPROVED: 0, REVIEW: 50, UNKNOWN: 25 })[licenseStatus] ?? 25
  const raw = S * V1.weights.severity + C * V1.weights.context + F * V1.weights.fix + L * V1.weights.license
  const score = Math.round(Math.max(0, Math.min(100, raw)))
  return { score, level: V1.level(score) }
}

module.exports = { DEFAULT_PARAMS, band, exposure, scoreFindings, aggregate, v1Score, actionability }
