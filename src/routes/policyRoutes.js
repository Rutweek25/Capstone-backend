const express = require('express')
const router = express.Router()
const policyController = require('../controllers/policyController')

router.post('/projects/:id/policies/evaluate', policyController.evaluatePolicies)
router.get('/projects/:id/policies/results', policyController.getPolicyResults)
router.get('/projects/:id/policies', policyController.getPolicies)

router.post('/policies', policyController.createPolicy)
router.put('/policies/:id', policyController.updatePolicy)
router.delete('/policies/:id', policyController.deletePolicy)

module.exports = router
