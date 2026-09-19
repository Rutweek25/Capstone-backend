const mongoose = require('mongoose')
const Recommendation = require('../models/Recommendation')
const { generateRecommendations } = require('../services/recommendationEngine')

const inMemoryStore = require('../utils/inMemoryStore')

exports.generate = async (req, res, next) => {
  try {
    const projectId = req.params.id
    if (mongoose.connection.readyState === 1) {
      const result = await generateRecommendations(projectId)
      return res.json(result)
    }
    const memRecs = inMemoryStore.recommendations.get(projectId) || []
    res.json({ recommendations: memRecs, summary: { total: memRecs.length, critical: 0, high: 0, medium: 0, low: 0, info: 0, open: memRecs.length } })
  } catch (err) {
    next(err)
  }
}

exports.getRecommendations = async (req, res, next) => {
  try {
    const projectId = req.params.id
    let list = []
    if (mongoose.connection.readyState === 1) {
      list = await Recommendation.find({ projectId }).sort({ createdAt: -1 }).lean()
    } else {
      list = inMemoryStore.recommendations.get(projectId) || []
    }
    res.json({ projectId, recommendations: list })
  } catch (err) {
    const list = inMemoryStore.recommendations.get(req.params.id) || []
    res.json({ projectId: req.params.id, recommendations: list })
  }
}

exports.getSummary = async (req, res, next) => {
  try {
    const projectId = req.params.id
    let list = []
    if (mongoose.connection.readyState === 1) {
      list = await Recommendation.find({ projectId }).lean()
    } else {
      list = inMemoryStore.recommendations.get(projectId) || []
    }
    const summary = {
      total: list.length,
      critical: list.filter(r => r.priority === 'CRITICAL').length,
      high: list.filter(r => r.priority === 'HIGH').length,
      medium: list.filter(r => r.priority === 'MEDIUM').length,
      low: list.filter(r => r.priority === 'LOW').length,
      info: list.filter(r => r.priority === 'INFO').length,
      open: list.filter(r => r.status === 'OPEN').length
    }
    res.json({ projectId, summary })
  } catch (err) {
    res.json({ projectId: req.params.id, summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, open: 0 } })
  }
}

exports.getRecommendationById = async (req, res, next) => {
  try {
    const projectId = req.params.id
    const recId = req.params.recommendationId
    if (mongoose.connection.readyState !== 1) {
      const memRecs = inMemoryStore.recommendations.get(projectId) || []
      const found = memRecs.find(r => r._id === recId)
      if (found) return res.json({ recommendation: found })
      return res.status(404).json({ message: 'Recommendation not found' })
    }
    const doc = await Recommendation.findOne({ _id: recId, projectId }).lean()
    if (!doc) return res.status(404).json({ message: 'Recommendation not found' })
    res.json({ recommendation: doc })
  } catch (err) {
    next(err)
  }
}

exports.updateStatus = async (req, res, next) => {
  try {
    const projectId = req.params.id
    const recId = req.params.recommendationId
    const { status } = req.body
    if (mongoose.connection.readyState !== 1) {
      const memRecs = inMemoryStore.recommendations.get(projectId) || []
      const found = memRecs.find(r => r._id === recId)
      if (found) {
        found.status = status || 'OPEN'
        return res.json({ recommendation: found })
      }
      return res.status(404).json({ message: 'Recommendation not found' })
    }
    const doc = await Recommendation.findOneAndUpdate(
      { _id: recId, projectId },
      { status, updatedAt: new Date() },
      { new: true }
    )
    if (!doc) return res.status(404).json({ message: 'Recommendation not found' })
    res.json({ recommendation: doc })
  } catch (err) {
    next(err)
  }
}
