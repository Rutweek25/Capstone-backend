const express = require('express')
const router = express.Router()
const dependencyController = require('../controllers/dependencyController')

router.post('/:id/dependencies/analyze', dependencyController.analyzeDependencies)
router.get('/:id/dependencies', dependencyController.getDependencies)
router.get('/:id/graph', dependencyController.getDependencyGraphData)

module.exports = router
