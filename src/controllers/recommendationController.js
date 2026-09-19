const mongoose = require('mongoose')
const Recommendation = require('../models/Recommendation')
const { generateRecommendations } = require('../services/recommendationEngine')

exports.generate = async (req, res, next) => {
  try {
    const projectId = req.params.id
    if (mongoose.connection.readyState !== 1) {
      return res.json({
        recommendations: [],
        summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, open: 0 }
      })
    }
    const result = await generateRecommendations(projectId)
    res.json(result)
  } catch (err) {
    next(err)
  }
}

exports.getRecommendations = async (req, res, next) => {
  try {
    const projectId = req.params.id
    if (mongoose.connection.readyState !== 1) {
      return res.json({ projectId, recommendations: [] })
    }
    const list = await Recommendation.find({ projectId }).sort({ createdAt: -1 }).lean()
    res.json({ projectId, recommendations: list })
  } catch (err) {
    res.json({ projectId: req.params.id, recommendations: [] })
  }
}

exports.getSummary = async (req, res, next) => {
  try {
    const projectId = req.params.id
    if (mongoose.connection.readyState !== 1) {
      return res.json({
        projectId,
        summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, open: 0 }
      })
    }
    const list = await Recommendation.find({ projectId }).lean()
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
    if (mongoose.connection.readyState !== 1) {
      return res.status(404).json({ message: 'Recommendation not found' })
    }
    const doc = await Recommendation.findById(req.params.recommendationId).lean()
    if (!doc) return res.status(404).json({ message: 'Recommendation not found' })
    res.json({ recommendation: doc })
  } catch (err) {
    next(err)
  }
}

exports.updateStatus = async (req, res, next) => {
  try {
    const { status } = req.body
    if (mongoose.connection.readyState !== 1) {
      return res.json({ recommendation: { _id: req.params.recommendationId, status: status || 'OPEN' } })
    }
    const doc = await Recommendation.findByIdAndUpdate(
      req.params.recommendationId,
      { status, updatedAt: new Date() },
      { new: true }
    )
    if (!doc) return res.status(404).json({ message: 'Recommendation not found' })
    res.json({ recommendation: doc })
  } catch (err) {
    next(err)
  }
}
