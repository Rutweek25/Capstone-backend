const mongoose = require('mongoose')
const Policy = require('../models/Policy')
const { evaluatePolicies } = require('../services/policyEngine')
const { DEFAULT_RULES } = require('../core/policy')
const inMemoryStore = require('../utils/inMemoryStore')

// v1 answered every database outage *and every evaluation error* with a fabricated
// { overall: 'PASSED' } result. v2 never invents a verdict.
const UNAVAILABLE = { message: 'Policy evaluation unavailable (fail-closed): no verdict can be issued.' }

async function evaluateOrStored(projectId) {
  if (mongoose.connection.readyState === 1) return evaluatePolicies(projectId)
  return inMemoryStore.policies.get(projectId) || null
}

exports.evaluatePolicies = async (req, res) => {
  try {
    const result = await evaluateOrStored(req.params.id)
    if (!result) return res.status(503).json(UNAVAILABLE)
    res.json({ projectId: req.params.id, result })
  } catch (err) {
    res.status(500).json({ ...UNAVAILABLE, detail: err.message })
  }
}
exports.getPolicyResults = exports.evaluatePolicies

exports.getPolicies = async (req, res) => {
  try {
    const custom = mongoose.connection.readyState === 1 && req.user ? await Policy.find({ ownerId: req.user._id }).lean() : []
    res.json({ defaults: DEFAULT_RULES, policies: custom })
  } catch (err) { res.status(500).json({ message: 'Could not load policies', detail: err.message }) }
}

// ---- organisation rules: owner-scoped, whitelisted fields (v1 used Policy.create(req.body) and
// let any authenticated user update/delete any tenant's policy by id)
const RULE_FIELDS = ['id', 'category', 'description', 'target', 'where', 'aggregate', 'field', 'op', 'threshold', 'verdict', 'enabled']
function sanitize(body) {
  const out = {}
  if (typeof body.name === 'string') out.name = body.name.slice(0, 120)
  if (['SECURITY', 'LICENSE', 'SBOM', 'COMPLIANCE'].includes(body.category)) out.category = body.category
  if (typeof body.enabled === 'boolean') out.enabled = body.enabled
  if (Array.isArray(body.rules)) {
    out.rules = body.rules.slice(0, 50).map(r => Object.fromEntries(Object.entries(r || {}).filter(([k]) => RULE_FIELDS.includes(k))))
      .filter(r => typeof r.id === 'string' && (r.enabled === false || (['>', '>=', '<', '<=', '=='].includes(r.op) && ['PASS', 'REVIEW', 'FAIL'].includes(r.verdict))))
  }
  return out
}

exports.createPolicy = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) return res.status(503).json({ message: 'Database unavailable' })
    const data = sanitize(req.body || {})
    if (!data.name || !data.category) return res.status(400).json({ message: 'name and category are required' })
    const p = await Policy.create({ ...data, ownerId: req.user._id })
    res.status(201).json({ policy: p })
  } catch (err) { next(err) }
}

exports.updatePolicy = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) return res.status(503).json({ message: 'Database unavailable' })
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(404).json({ message: 'Policy not found' })
    const p = await Policy.findOneAndUpdate({ _id: req.params.id, ownerId: req.user._id }, { ...sanitize(req.body || {}), updatedAt: new Date() }, { new: true })
    if (!p) return res.status(404).json({ message: 'Policy not found' })
    res.json({ policy: p })
  } catch (err) { next(err) }
}

exports.deletePolicy = async (req, res, next) => {
  try {
    if (mongoose.connection.readyState !== 1) return res.status(503).json({ message: 'Database unavailable' })
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) return res.status(404).json({ message: 'Policy not found' })
    const r = await Policy.deleteOne({ _id: req.params.id, ownerId: req.user._id })
    if (!r.deletedCount) return res.status(404).json({ message: 'Policy not found' })
    res.json({ success: true })
  } catch (err) { next(err) }
}
