'use strict'
/**
 * SDSCC v2 — SPDX license-expression engine.
 *
 *  1. normalise()  messy npm "license" metadata -> canonical SPDX expression (or a status)
 *  2. parse()      recursive-descent parser for the SPDX 2.3 expression grammar
 *                  (precedence WITH > AND > OR, parentheses, "+", LicenseRef-)
 *  3. evaluate()   lattice semantics: a leaf maps to a policy verdict, AND takes the
 *                  join (all terms must be honoured), OR takes the meet (the licensee may
 *                  choose the most favourable alternative). v1 treated "MIT OR GPL-3.0" as
 *                  REVIEW because it split on OR/AND without semantics.
 */
const DATA = require('./data/spdx.json')

const LICENSES = DATA.licenses
const LOWER = new Map(Object.keys(LICENSES).map(k => [k.toLowerCase(), k]))
const DEPRECATED = new Map(Object.entries(DATA.deprecated).map(([k, v]) => [k.toLowerCase(), v]))
const EXCEPTIONS = new Map(DATA.exceptions.map(e => [e.toLowerCase(), e]))
const WEAKENING = new Set(DATA.weakeningExceptions)

const CATEGORY_RANK = { PUBLIC_DOMAIN: 0, PERMISSIVE: 1, WEAK_COPYLEFT: 2, OTHER: 3, UNKNOWN: 4, STRONG_COPYLEFT: 5, NETWORK_COPYLEFT: 6, RESTRICTED: 7 }

// common non-SPDX spellings found in npm metadata (keys are normalised with aliasKey())
const ALIASES = {
  'mit': 'MIT', 'mit license': 'MIT', 'the mit license': 'MIT', 'mit/x11': 'MIT', 'mit x11': 'MIT', 'expat': 'MIT', 'mit-style': 'MIT',
  'isc license': 'ISC', 'apache 2.0': 'Apache-2.0', 'apache 2': 'Apache-2.0', 'apache-2': 'Apache-2.0', 'apache2': 'Apache-2.0', 'apache v2': 'Apache-2.0',
  'apache license 2.0': 'Apache-2.0', 'apache license version 2.0': 'Apache-2.0', 'apache license, version 2.0': 'Apache-2.0', 'apache': 'Apache-2.0',
  'apache license': 'Apache-2.0', 'apache-2.0 license': 'Apache-2.0', 'asl 2.0': 'Apache-2.0',
  'bsd': 'BSD-2-Clause', 'bsd license': 'BSD-2-Clause', 'simplified bsd': 'BSD-2-Clause', 'freebsd': 'BSD-2-Clause', 'bsd-2': 'BSD-2-Clause', 'bsd 2-clause': 'BSD-2-Clause',
  'new bsd': 'BSD-3-Clause', 'bsd-3': 'BSD-3-Clause', 'bsd 3-clause': 'BSD-3-Clause', 'modified bsd': 'BSD-3-Clause', 'bsd-new': 'BSD-3-Clause', 'revised bsd': 'BSD-3-Clause',
  'bsd-like': 'BSD-3-Clause', 'bsd style': 'BSD-3-Clause', 'bsd-style': 'BSD-3-Clause',
  'mpl 2.0': 'MPL-2.0', 'mpl-2': 'MPL-2.0', 'mozilla public license 2.0': 'MPL-2.0', 'cc0': 'CC0-1.0', 'cc0 1.0': 'CC0-1.0', 'public domain': 'LicenseRef-PublicDomain',
  'publicdomain': 'LicenseRef-PublicDomain', 'wtfpl': 'WTFPL', 'zlib': 'Zlib', 'boost': 'BSL-1.0', 'bsl': 'BSL-1.0', 'python': 'Python-2.0',
  'gplv2': 'GPL-2.0-only', 'gpl v2': 'GPL-2.0-only', 'gpl-2': 'GPL-2.0-only', 'gpl 2': 'GPL-2.0-only', 'gplv3': 'GPL-3.0-only', 'gpl v3': 'GPL-3.0-only', 'gpl-3': 'GPL-3.0-only',
  'gpl 3': 'GPL-3.0-only', 'gpl': 'LicenseRef-GPL-unversioned', 'lgpl': 'LicenseRef-LGPL-unversioned', 'lgplv3': 'LGPL-3.0-only', 'lgplv2.1': 'LGPL-2.1-only',
  'lgpl-2': 'LGPL-2.0-only', 'agpl': 'AGPL-3.0-only', 'agplv3': 'AGPL-3.0-only', 'agpl-3': 'AGPL-3.0-only', 'eclipse public license 2.0': 'EPL-2.0',
  'commons clause': 'LicenseRef-Commons-Clause', 'cc-by': 'CC-BY-4.0', 'cc by 4.0': 'CC-BY-4.0', 'cc by 3.0': 'CC-BY-3.0', 'blue oak': 'BlueOak-1.0.0', 'unlicense': 'Unlicense'
}
const LICENSEREF_CATEGORY = {
  'LicenseRef-PublicDomain': 'PUBLIC_DOMAIN', 'LicenseRef-GPL-unversioned': 'STRONG_COPYLEFT', 'LicenseRef-LGPL-unversioned': 'WEAK_COPYLEFT',
  'LicenseRef-Commons-Clause': 'RESTRICTED', 'LicenseRef-UNLICENSED': 'RESTRICTED'
}

function aliasKey(s) {
  return s.toLowerCase().replace(/[“”"']/g, '').replace(/\s+/g, ' ').replace(/\s*,\s*/g, ', ').replace(/^the /, '').trim()
}

// ---------------------------------------------------------------------------------------------
// Tokeniser and parser

class ParseError extends Error {}

function tokenize(s, lenient) {
  const out = []
  const re = /\s*(\(|\)|[A-Za-z0-9.+:_-]+)\s*/y
  let m
  let pos = 0
  while (pos < s.length) {
    re.lastIndex = pos
    m = re.exec(s)
    if (!m) throw new ParseError(`Unexpected character at ${pos}: ${s[pos]}`)
    pos = re.lastIndex
    let t = m[1]
    const up = t.toUpperCase()
    if (up === 'AND' || up === 'OR' || up === 'WITH') {
      if (t !== up && !lenient) throw new ParseError(`Operator must be upper case: ${t}`)
      t = up
      out.push({ type: 'op', value: t })
    } else if (t === '(' || t === ')') out.push({ type: t })
    else out.push({ type: 'id', value: t })
  }
  return out
}

function resolveId(raw, lenient, notes) {
  let plus = false
  let id = raw
  if (id.endsWith('+') && !LICENSES[id] && !DEPRECATED.has(id.toLowerCase())) { plus = true; id = id.slice(0, -1) }
  if (/^(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$/.test(id)) return { id, plus, ref: true }
  if (LICENSES[id]) return { id, plus }
  const dep = DEPRECATED.get(raw.toLowerCase()) || DEPRECATED.get(id.toLowerCase())
  if (dep && (lenient || LICENSES[raw] === undefined)) {
    notes.push(`deprecated:${raw}->${dep}`)
    if (dep.includes(' WITH ')) { const [l, e] = dep.split(' WITH '); return { id: l, plus: false, exception: e } }
    return { id: dep, plus: dep.endsWith('-or-later') ? false : (raw.endsWith('+') ? false : plus) }
  }
  if (lenient) {
    const c = LOWER.get(id.toLowerCase())
    if (c) { notes.push(`case:${raw}->${c}`); return { id: c, plus } }
    const a = ALIASES[aliasKey(raw)]
    if (a) { notes.push(`alias:${raw}->${a}`); return { id: a, plus: false, ref: a.startsWith('LicenseRef-') } }
  }
  throw new ParseError(`Unknown license identifier: ${raw}`)
}

function parse(s, { lenient = false } = {}) {
  const notes = []
  const toks = tokenize(String(s), lenient)
  let i = 0
  const peek = () => toks[i]
  const parseOr = () => {
    let left = parseAnd()
    while (peek() && peek().type === 'op' && peek().value === 'OR') { i++; left = { type: 'OR', left, right: parseAnd() } }
    return left
  }
  const parseAnd = () => {
    let left = parseWith()
    while (peek() && peek().type === 'op' && peek().value === 'AND') { i++; left = { type: 'AND', left, right: parseWith() } }
    return left
  }
  const parseWith = () => {
    const t = peek()
    if (!t) throw new ParseError('Unexpected end of expression')
    if (t.type === '(') {
      i++
      const e = parseOr()
      if (!peek() || peek().type !== ')') throw new ParseError('Missing )')
      i++
      return e
    }
    if (t.type !== 'id') throw new ParseError('Expected license identifier')
    i++
    const leaf = { type: 'LICENSE', ...resolveId(t.value, lenient, notes) }
    if (peek() && peek().type === 'op' && peek().value === 'WITH') {
      i++
      const ex = peek()
      if (!ex || ex.type !== 'id') throw new ParseError('Expected exception after WITH')
      i++
      const canonical = EXCEPTIONS.get(ex.value.toLowerCase())
      if (!canonical) throw new ParseError(`Unknown license exception: ${ex.value}`)
      if (canonical !== ex.value && !lenient) throw new ParseError(`Exception must match case: ${ex.value}`)
      leaf.exception = canonical
    }
    return leaf
  }
  const ast = parseOr()
  if (i !== toks.length) throw new ParseError('Trailing tokens')
  return { ast, notes }
}

function stringify(ast, parentPrec = 0) {
  if (ast.type === 'LICENSE') return ast.id + (ast.plus ? '+' : '') + (ast.exception ? ' WITH ' + ast.exception : '')
  const prec = ast.type === 'OR' ? 1 : 2
  const s = `${stringify(ast.left, prec)} ${ast.type} ${stringify(ast.right, prec)}`
  return prec < parentPrec ? `(${s})` : s
}

function leaves(ast, acc = []) {
  if (!ast) return acc
  if (ast.type === 'LICENSE') acc.push(ast)
  else { leaves(ast.left, acc); leaves(ast.right, acc) }
  return acc
}

// ---------------------------------------------------------------------------------------------
// Normalisation of package metadata

/**
 * @returns {{status:'SPDX'|'CORRECTED'|'UNLICENSED'|'CUSTOM'|'NONE'|'UNKNOWN', expression:string|null, ast:object|null, raw:any, notes:string[]}}
 */
function normalize(raw) {
  if (raw === null || raw === undefined || raw === '') return { status: 'NONE', expression: null, ast: null, raw, notes: [] }
  if (Array.isArray(raw)) {
    const parts = raw.map(normalize).filter(p => p.ast)
    if (!parts.length) return { status: 'UNKNOWN', expression: null, ast: null, raw, notes: ['legacy licenses[] array without recognisable entries'] }
    const ast = parts.slice(1).reduce((acc, p) => ({ type: 'OR', left: acc, right: p.ast }), parts[0].ast)
    return { status: 'CORRECTED', expression: stringify(ast), ast, raw, notes: ['legacy licenses[] array interpreted as OR'] }
  }
  if (typeof raw === 'object') return { ...normalize(raw.type || raw.name || null), raw }
  let s = String(raw).trim().replace(/\*+$/, '')
  if (/^UNLICEN[SC]ED$/i.test(s)) return { status: 'UNLICENSED', expression: 'LicenseRef-UNLICENSED', ast: { type: 'LICENSE', id: 'LicenseRef-UNLICENSED', ref: true }, raw, notes: [] }
  if (/^SEE LICEN[SC]E IN /i.test(s)) return { status: 'CUSTOM', expression: 'LicenseRef-Custom', ast: { type: 'LICENSE', id: 'LicenseRef-Custom', ref: true }, raw, notes: [s] }
  try { const { ast } = parse(s); return { status: 'SPDX', expression: stringify(ast), ast, raw, notes: [] } } catch (e) { /* fall through */ }
  try { const { ast, notes } = parse(s, { lenient: true }); return { status: 'CORRECTED', expression: stringify(ast), ast, raw, notes } } catch (e) { /* fall through */ }
  const alias = ALIASES[aliasKey(s)]
  if (alias) { const { ast } = parse(alias); return { status: 'CORRECTED', expression: alias, ast, raw, notes: [`alias:${s}->${alias}`] } }
  // dual-licence conventions: "MIT/Apache-2.0", "MIT, GPL-2.0", "Dual MIT/GPL"
  s = s.replace(/^dual(ly)?[- ]licen[sc]ed( under)?:?\s*/i, '').replace(/^dual\s+/i, '')
  if (/[/,]|\s+or\s+/i.test(s)) {
    const parts = s.split(/\s*\/\s*|\s*,\s*|\s+or\s+/i).filter(Boolean).map(p => normalize(p))
    if (parts.length > 1 && parts.every(p => p.ast)) {
      const ast = parts.slice(1).reduce((acc, p) => ({ type: 'OR', left: acc, right: p.ast }), parts[0].ast)
      return { status: 'CORRECTED', expression: stringify(ast), ast, raw, notes: ['dual-licence separator interpreted as OR'] }
    }
  }
  return { status: 'UNKNOWN', expression: null, ast: null, raw, notes: [] }
}

// ---------------------------------------------------------------------------------------------
// Categories, compatibility and lattice evaluation

function leafCategory(leaf) {
  if (leaf.ref) return LICENSEREF_CATEGORY[leaf.id] || 'UNKNOWN'
  let cat = LICENSES[leaf.id] || 'UNKNOWN'
  if (leaf.exception && WEAKENING.has(leaf.exception)) {
    if (cat === 'STRONG_COPYLEFT' || cat === 'NETWORK_COPYLEFT') cat = 'WEAK_COPYLEFT'
  }
  return cat
}

const VERDICT_RANK = { PASS: 0, REVIEW: 1, FAIL: 2 }
const joinV = (a, b) => (VERDICT_RANK[a] >= VERDICT_RANK[b] ? a : b)
const meetV = (a, b) => (VERDICT_RANK[a] <= VERDICT_RANK[b] ? a : b)

const GPL2_ONLY = new Set(['GPL-2.0-only', 'LGPL-2.0-only'])
const isGPL2Only = l => GPL2_ONLY.has(l.id) && !l.plus
const gplFamily = id => (/^A?GPL-|^LGPL-/.test(id) ? id.replace(/-(only|or-later)$/, '') : null)

/**
 * Outbound-licence compatibility of one dependency leaf with the project's own licence.
 * Encodes the widely used FSF/OSI compatibility facts; anything not covered yields REVIEW.
 */
function leafVerdict(leaf, ctx) {
  const cat = leafCategory(leaf)
  const proj = ctx.projectLeaves || []
  const projCats = proj.map(leafCategory)
  const projIsCopyleft = projCats.some(c => c === 'STRONG_COPYLEFT' || c === 'NETWORK_COPYLEFT')
  const distributed = ctx.distribution !== 'internal'
  switch (cat) {
    case 'PUBLIC_DOMAIN': return 'PASS'
    case 'PERMISSIVE':
      // Apache-2.0 patent/termination terms are incompatible with GPL-2.0-only outbound licensing
      if (leaf.id === 'Apache-2.0' && proj.length && proj.every(isGPL2Only)) return 'FAIL'
      return 'PASS'
    case 'WEAK_COPYLEFT': return projIsCopyleft ? 'PASS' : (ctx.weakCopyleft || 'REVIEW')
    case 'OTHER':
    case 'UNKNOWN': return 'REVIEW'
    case 'STRONG_COPYLEFT': {
      if (!projIsCopyleft) return distributed ? 'FAIL' : 'REVIEW'
      const depFam = gplFamily(leaf.id)
      const ok = proj.some(p => {
        const pf = gplFamily(p.id)
        if (!pf || !depFam) return false
        if (depFam.endsWith('2.0') && pf.endsWith('3.0')) return leaf.id.endsWith('-or-later') || leaf.plus
        if (depFam.endsWith('3.0') && pf.endsWith('2.0')) return p.id.endsWith('-or-later') || p.plus
        return true
      })
      return ok ? 'PASS' : (distributed ? 'FAIL' : 'REVIEW')
    }
    case 'NETWORK_COPYLEFT': {
      if (proj.some(p => /^AGPL-3\.0/.test(p.id))) return 'PASS'
      if (proj.some(p => /^GPL-3\.0/.test(p.id))) return 'REVIEW' // GPLv3 s.13 permits combination with AGPLv3
      return 'FAIL'
    }
    case 'RESTRICTED': return 'FAIL'
    default: return 'REVIEW'
  }
}

/**
 * Evaluate an expression AST to a verdict; returns the verdict and the licence choice that
 * attains it (the "effective" licence path the organisation can comply with).
 */
function evaluate(ast, ctx = {}) {
  if (!ast) {
    const devOnly = ctx.scope === 'dev' || ctx.scope === 'devOptional'
    return { verdict: devOnly ? 'PASS' : 'REVIEW', effective: [], categories: ['UNKNOWN'] }
  }
  if (ast.type === 'LICENSE') {
    let v = leafVerdict(ast, ctx)
    if (ctx.scope === 'dev' || ctx.scope === 'devOptional') v = v === 'FAIL' ? 'REVIEW' : 'PASS' // build-time only: not redistributed
    return { verdict: v, effective: [ast], categories: [leafCategory(ast)] }
  }
  const l = evaluate(ast.left, ctx)
  const r = evaluate(ast.right, ctx)
  if (ast.type === 'AND') return { verdict: joinV(l.verdict, r.verdict), effective: [...l.effective, ...r.effective], categories: [...l.categories, ...r.categories] }
  // OR: choose the alternative with the best verdict; tie -> the less restrictive category
  const lr = Math.max(...l.categories.map(c => CATEGORY_RANK[c]))
  const rr = Math.max(...r.categories.map(c => CATEGORY_RANK[c]))
  const pickLeft = VERDICT_RANK[l.verdict] < VERDICT_RANK[r.verdict] || (l.verdict === r.verdict && lr <= rr)
  return pickLeft ? l : r
}

/** Category of the effective (chosen) licence path = most restrictive category in that path. */
function effectiveCategory(evalResult) {
  return evalResult.categories.reduce((a, c) => (CATEGORY_RANK[c] > CATEGORY_RANK[a] ? c : a), 'PUBLIC_DOMAIN')
}

/**
 * Analyse one component's licence metadata against the project context.
 * @param raw npm license field value
 * @param ctx {projectLicense, distribution:'distributed'|'internal'|'saas', scope}
 */
function analyzeLicense(raw, ctx = {}) {
  const n = normalize(raw)
  let projectLeaves = ctx.projectLeaves
  if (!projectLeaves) {
    const pn = normalize(ctx.projectLicense)
    projectLeaves = pn.ast ? leaves(pn.ast) : []
  }
  const ev = evaluate(n.ast, { ...ctx, projectLeaves })
  const category = n.ast ? effectiveCategory(ev) : 'UNKNOWN'
  return {
    raw, status: n.status, expression: n.expression, notes: n.notes,
    category, verdict: ev.verdict, effectiveLicense: ev.effective.map(l => stringify(l)).join(' AND ') || null,
    licenseIds: n.ast ? leaves(n.ast).map(l => l.id) : []
  }
}

/** v1-compatible status for the existing UI: APPROVED / REVIEW / UNKNOWN */
function legacyStatus(result) {
  if (!result.expression) return 'UNKNOWN'
  return result.verdict === 'PASS' ? 'APPROVED' : 'REVIEW'
}

module.exports = {
  parse, normalize, stringify, leaves, evaluate, analyzeLicense, leafCategory, leafVerdict, legacyStatus,
  effectiveCategory, ParseError, CATEGORY_RANK, LICENSES, ALIASES
}
