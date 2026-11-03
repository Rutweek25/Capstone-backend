'use strict'
/**
 * SDSCC v2 — CVSS base-score computation from vector strings.
 *
 * OSV records carry CVSS *vectors*, not numeric scores (severity[].score is e.g.
 * "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), so the score must be computed.
 * CVSS v3.0/v3.1 and v2.0 follow the FIRST specification formulas implemented below;
 * CVSS v4.0 (MacroVector lookup + interpolation) is delegated to ae-cvss-calculator.
 */

const V3 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR_U: { N: 0.85, L: 0.62, H: 0.27 },
  PR_C: { N: 0.85, L: 0.68, H: 0.5 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 }
}

function parseVector(vector) {
  const parts = String(vector).trim().split('/')
  const out = {}
  for (const p of parts) {
    const i = p.indexOf(':')
    if (i > 0) out[p.slice(0, i)] = p.slice(i + 1)
  }
  return out
}

/** CVSS v3.1 Roundup (spec Appendix A): avoids floating-point artefacts. */
function roundup31(x) {
  const i = Math.round(x * 100000)
  if (i % 10000 === 0) return i / 100000
  return (Math.floor(i / 10000) + 1) / 10
}
function roundup30(x) { return Math.ceil(x * 10) / 10 }

function cvss3Base(vector) {
  const m = parseVector(vector)
  const version = m.CVSS === '3.0' ? '3.0' : '3.1'
  for (const k of ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']) if (!(k in m)) throw new Error('Incomplete CVSS v3 vector: ' + vector)
  const changed = m.S === 'C'
  const iss = 1 - (1 - V3.CIA[m.C]) * (1 - V3.CIA[m.I]) * (1 - V3.CIA[m.A])
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss
  const pr = (changed ? V3.PR_C : V3.PR_U)[m.PR]
  const exploitability = 8.22 * V3.AV[m.AV] * V3.AC[m.AC] * pr * V3.UI[m.UI]
  if ([V3.AV[m.AV], V3.AC[m.AC], pr, V3.UI[m.UI]].some(x => x === undefined)) throw new Error('Invalid CVSS v3 metric value: ' + vector)
  const round = version === '3.0' ? roundup30 : roundup31
  let base = 0
  if (impact > 0) base = changed ? round(Math.min(1.08 * (impact + exploitability), 10)) : round(Math.min(impact + exploitability, 10))
  // temporal score, only when temporal metrics are present in the vector
  let temporal = null
  if (m.E || m.RL || m.RC) {
    const E = { X: 1, H: 1, F: 0.97, P: 0.94, U: 0.91 }[m.E || 'X']
    const RL = { X: 1, U: 1, W: 0.97, T: 0.96, O: 0.95 }[m.RL || 'X']
    const RC = { X: 1, C: 1, R: 0.96, U: 0.92 }[m.RC || 'X']
    if ([E, RL, RC].every(x => x !== undefined)) temporal = round(base * E * RL * RC)
  }
  return { version, base, temporal, impact: Math.round(impact * 10) / 10, exploitability: Math.round(exploitability * 10) / 10, metrics: m }
}

const V2 = {
  AV: { L: 0.395, A: 0.646, N: 1.0 },
  AC: { H: 0.35, M: 0.61, L: 0.71 },
  Au: { M: 0.45, S: 0.56, N: 0.704 },
  CIA: { N: 0, P: 0.275, C: 0.66 }
}
function cvss2Base(vector) {
  const m = parseVector(vector.replace(/^\(|\)$/g, ''))
  for (const k of ['AV', 'AC', 'Au', 'C', 'I', 'A']) if (!(k in m)) throw new Error('Incomplete CVSS v2 vector: ' + vector)
  const impact = 10.41 * (1 - (1 - V2.CIA[m.C]) * (1 - V2.CIA[m.I]) * (1 - V2.CIA[m.A]))
  const exploitability = 20 * V2.AV[m.AV] * V2.AC[m.AC] * V2.Au[m.Au]
  const f = impact === 0 ? 0 : 1.176
  const base = Math.round(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f * 10) / 10
  return { version: '2.0', base: Math.max(0, base), impact, exploitability, metrics: m }
}

let ae = null
function cvss4Base(vector) {
  if (ae === null) {
    try { ae = require('ae-cvss-calculator') } catch (e) { ae = false }
  }
  if (!ae) throw new Error('CVSS v4.0 scoring requires ae-cvss-calculator')
  const v = new ae.Cvss4P0(vector)
  const s = v.calculateScores()
  return { version: '4.0', base: s.base, metrics: parseVector(vector) }
}

/** Qualitative rating (CVSS v3.x / v4.0 bands; v2 has no "Critical"). */
function qualitative(score, version = '3.1') {
  if (score == null || Number.isNaN(score)) return 'UNKNOWN'
  if (score === 0) return 'NONE'
  if (version === '2.0') return score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW'
  if (score >= 9) return 'CRITICAL'
  if (score >= 7) return 'HIGH'
  if (score >= 4) return 'MEDIUM'
  return 'LOW'
}

/** Score any supported vector string; returns null for unsupported input. */
function scoreVector(vector) {
  if (!vector || typeof vector !== 'string') return null
  try {
    if (vector.startsWith('CVSS:3.')) return cvss3Base(vector)
    if (vector.startsWith('CVSS:4.0')) return cvss4Base(vector)
    if (/^\(?AV:[LAN]\/AC:[HML]\/Au:[MSN]/.test(vector)) return cvss2Base(vector)
  } catch (e) {
    return { version: null, base: null, error: e.message }
  }
  return null
}

module.exports = { cvss3Base, cvss2Base, cvss4Base, scoreVector, qualitative, roundup31, parseVector }
