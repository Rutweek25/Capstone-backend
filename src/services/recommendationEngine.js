const Recommendation = require('../models/Recommendation')
const Project = require('../models/Project')
const Dependency = require('../models/Dependency')
const Vulnerability = require('../models/Vulnerability')
const License = require('../models/License')
const RiskAnalysis = require('../models/RiskAnalysis')
const SBOM = require('../models/SBOM')
const { evaluatePolicies } = require('./policyEngine')

async function generateRecommendations(projectId) {
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')

  // Load existing analysis records from MongoDB
  const vulns = await Vulnerability.find({ projectId }).lean()
  const licenses = await License.find({ projectId }).lean()
  const risks = await RiskAnalysis.find({ projectId }).lean()
  const sbom = await SBOM.findOne({ projectId }).lean()
  let policyEval = null
  try {
    policyEval = await evaluatePolicies(projectId)
  } catch (e) {
    // optional evaluation fallback
  }

  // Clear previous recommendations for clean regeneration
  await Recommendation.deleteMany({ projectId })

  const recDocs = []

  // 1. Vulnerability Security Recommendations
  for (const v of vulns) {
    const sev = (v.severity || 'UNKNOWN').toUpperCase()
    let priority = 'MEDIUM'
    if (sev.includes('CRITICAL')) priority = 'CRITICAL'
    else if (sev.includes('HIGH')) priority = 'HIGH'
    else if (sev.includes('MEDIUM')) priority = 'MEDIUM'
    else if (sev.includes('LOW')) priority = 'LOW'
    else priority = 'INFO'

    const hasFix = Array.isArray(v.fixedVersions) && v.fixedVersions.length > 0
    const recVer = hasFix ? v.fixedVersions.join(', ') : 'No fix reported'
    const action = hasFix 
      ? `Upgrade ${v.packageName} from version ${v.packageVersion} to ${recVer} or later.`
      : `Monitor advisory ${v.vulnerabilityId} and consider replacing or isolating ${v.packageName}.`

    const riskDoc = risks.find(r => String(r.vulnerabilityId) === String(v._id))

    recDocs.push({
      projectId,
      dependencyId: v.dependencyId,
      vulnerabilityId: v._id,
      category: 'SECURITY',
      priority,
      title: `Security Vulnerability in ${v.packageName}`,
      description: v.summary || `Vulnerability ${v.vulnerabilityId} affects ${v.packageName}@${v.packageVersion}.`,
      reason: `Detected ${sev} vulnerability (${v.vulnerabilityId}) in ${v.packageName}.`,
      packageName: v.packageName,
      currentVersion: v.packageVersion,
      recommendedVersion: recVer,
      action,
      riskScore: riskDoc ? riskDoc.riskScore : (v.cvssScore ? Math.round((v.cvssScore / 10) * 100) : 50),
      riskLevel: riskDoc ? riskDoc.riskLevel : sev,
      status: 'OPEN'
    })
  }

  // 2. License Compliance Recommendations
  for (const lic of licenses) {
    const status = (lic.complianceStatus || 'UNKNOWN').toUpperCase()
    const spdx = (Array.isArray(lic.spdxIdentifier) ? lic.spdxIdentifier.join(' OR ') : lic.spdxIdentifier) || lic.normalizedLicense || lic.detectedLicense || 'UNKNOWN'

    if (status === 'REVIEW') {
      recDocs.push({
        projectId,
        dependencyId: lic.dependencyId,
        category: 'LICENSE',
        priority: 'MEDIUM',
        title: `License Policy Review Needed for ${lic.packageName}`,
        description: `Package ${lic.packageName} uses license ${spdx} which requires organizational review.`,
        reason: `License ${spdx} is classified under REVIEW policy status.`,
        packageName: lic.packageName,
        currentVersion: lic.packageVersion,
        recommendedVersion: 'N/A',
        action: `Review the license obligations of ${spdx} before production distribution.`,
        riskScore: 50,
        riskLevel: 'MEDIUM',
        status: 'OPEN'
      })
    } else if (status === 'UNKNOWN') {
      recDocs.push({
        projectId,
        dependencyId: lic.dependencyId,
        category: 'LICENSE',
        priority: 'MEDIUM',
        title: `Unidentified License in ${lic.packageName}`,
        description: `Package ${lic.packageName} does not state a recognized open-source SPDX license.`,
        reason: `License metadata missing or unrecognized for ${lic.packageName}.`,
        packageName: lic.packageName,
        currentVersion: lic.packageVersion,
        recommendedVersion: 'N/A',
        action: `Perform manual license verification for package ${lic.packageName}.`,
        riskScore: 35,
        riskLevel: 'LOW',
        status: 'OPEN'
      })
    }
  }

  // 3. SBOM Quality & Integrity Recommendations
  if (sbom) {
    if (sbom.integrityStatus === 'MODIFIED') {
      recDocs.push({
        projectId,
        category: 'SBOM',
        priority: 'CRITICAL',
        title: 'SBOM Cryptographic Integrity Check Failed',
        description: 'The stored SBOM file hash does not match the computed SHA-256 hash.',
        reason: 'Possible file modification or corruption detected.',
        packageName: project.projectName || 'Project Root',
        currentVersion: project.projectVersion || '1.0.0',
        recommendedVersion: 'N/A',
        action: 'Regenerate the CycloneDX SBOM specification and re-verify its SHA-256 integrity hash.',
        riskScore: 90,
        riskLevel: 'CRITICAL',
        status: 'OPEN'
      })
    } else if (typeof sbom.qualityScore === 'number' && sbom.qualityScore < 60) {
      recDocs.push({
        projectId,
        category: 'SBOM',
        priority: 'HIGH',
        title: 'Low SBOM Metadata Quality',
        description: `Current SBOM quality score is ${sbom.qualityScore}/100.`,
        reason: 'Essential software inventory fields are missing from SBOM specification.',
        packageName: project.projectName || 'Project Root',
        currentVersion: project.projectVersion || '1.0.0',
        recommendedVersion: 'N/A',
        action: 'Regenerate or improve SBOM metadata to satisfy quality thresholds.',
        riskScore: 75,
        riskLevel: 'HIGH',
        status: 'OPEN'
      })
    } else if (typeof sbom.qualityScore === 'number' && sbom.qualityScore < 90) {
      recDocs.push({
        projectId,
        category: 'SBOM',
        priority: 'MEDIUM',
        title: 'Moderate SBOM Metadata Completeness',
        description: `Current SBOM quality score is ${sbom.qualityScore}/100.`,
        reason: 'Some secondary component metadata attributes are incomplete.',
        packageName: project.projectName || 'Project Root',
        currentVersion: project.projectVersion || '1.0.0',
        recommendedVersion: 'N/A',
        action: 'Review missing SBOM component attributes and refresh SBOM artifact.',
        riskScore: 40,
        riskLevel: 'MEDIUM',
        status: 'OPEN'
      })
    }
  }

  // 4. Policy Verdict Recommendations
  if (policyEval && policyEval.policies) {
    if (policyEval.policies.security && policyEval.policies.security.result === 'FAIL') {
      recDocs.push({
        projectId,
        category: 'POLICY',
        priority: 'CRITICAL',
        title: 'Security Compliance Policy Failed',
        description: 'Project contains critical vulnerabilities violating security policy rules.',
        reason: policyEval.policies.security.reason,
        packageName: project.projectName || 'Project Root',
        currentVersion: project.projectVersion || '1.0.0',
        recommendedVersion: 'N/A',
        action: 'Resolve all critical security vulnerabilities to pass organizational compliance.',
        riskScore: 95,
        riskLevel: 'CRITICAL',
        status: 'OPEN'
      })
    }
    if (policyEval.policies.license && policyEval.policies.license.result === 'FAIL') {
      recDocs.push({
        projectId,
        category: 'POLICY',
        priority: 'HIGH',
        title: 'License Compliance Policy Failed',
        description: 'Dependencies violate organizational license policies.',
        reason: policyEval.policies.license.reason,
        packageName: project.projectName || 'Project Root',
        currentVersion: project.projectVersion || '1.0.0',
        recommendedVersion: 'N/A',
        action: 'Replace or seek legal exemption for non-compliant license dependencies.',
        riskScore: 80,
        riskLevel: 'HIGH',
        status: 'OPEN'
      })
    }
  }

  // Store in database
  let createdDocs = []
  if (recDocs.length > 0) {
    createdDocs = await Recommendation.insertMany(recDocs)
  }

  // Calculate summary counters
  const summary = {
    total: createdDocs.length,
    critical: createdDocs.filter(r => r.priority === 'CRITICAL').length,
    high: createdDocs.filter(r => r.priority === 'HIGH').length,
    medium: createdDocs.filter(r => r.priority === 'MEDIUM').length,
    low: createdDocs.filter(r => r.priority === 'LOW').length,
    info: createdDocs.filter(r => r.priority === 'INFO').length,
    open: createdDocs.filter(r => r.status === 'OPEN').length
  }

  return { recommendations: createdDocs, summary }
}

module.exports = { generateRecommendations }
