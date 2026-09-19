const Policy = require('../models/Policy')
const Project = require('../models/Project')
const RiskAnalysis = require('../models/RiskAnalysis')
const License = require('../models/License')

// Default policies — can be overridden by Policy documents
const DEFAULTS = {
  SECURITY: { critical: 'FAIL', high: 'REVIEW', medium: 'PASS', low: 'PASS' },
  LICENSE: { APPROVED: 'PASS', REVIEW: 'REVIEW', UNKNOWN: 'REVIEW' },
  SBOM: { qualityGood: 'PASS', qualityFair: 'REVIEW', qualityPoor: 'FAIL', integrityVerified: 'PASS', integrityModified: 'FAIL' }
}

function evaluateSecurity(project, risks){
  // Determine counts
  const counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }
  for (const r of risks) counts[(r.riskLevel || 'UNKNOWN').toLowerCase()] = (counts[(r.riskLevel||'UNKNOWN').toLowerCase()]||0) + 1

  // load policy if exists
  return { result: (counts.critical>0)?'FAIL':((counts.high>0)?'REVIEW':'PASS'), reason: `Critical:${counts.critical} High:${counts.high} Medium:${counts.medium} Low:${counts.low}` }
}

function evaluateLicense(project, licenses = []){
  // compute from project license counts or licenses directly
  let review = project.reviewLicenses || 0
  let unknown = project.unknownLicenses || 0
  let approved = project.approvedLicenses || 0

  if (licenses && licenses.length > 0) {
    review = licenses.filter(l => l.complianceStatus === 'REVIEW').length
    unknown = licenses.filter(l => l.complianceStatus === 'UNKNOWN').length
    approved = licenses.filter(l => l.complianceStatus === 'APPROVED').length
  }

  let status = 'PASS'
  if (review > 0 || unknown > 0) status = review > 0 ? 'REVIEW' : 'REVIEW'
  const reason = `Approved:${approved} Review:${review} Unknown:${unknown}`
  return { result: status, reason }
}

function evaluateSBOM(project){
  const q = project.sbomQualityScore || 0
  const integrity = project.sbomIntegrityStatus || 'UNKNOWN'
  let qualityStatus = 'qualityPoor'
  if (q >= 90) qualityStatus = 'qualityGood'
  else if (q >= 60) qualityStatus = 'qualityFair'

  let qualityResult = DEFAULTS.SBOM[qualityStatus]
  let integrityResult = (integrity === 'VERIFIED') ? DEFAULTS.SBOM.integrityVerified : (integrity === 'MODIFIED' ? DEFAULTS.SBOM.integrityModified : 'REVIEW')
  const result = (qualityResult === 'FAIL' || integrityResult === 'FAIL') ? 'FAIL' : ((qualityResult === 'REVIEW' || integrityResult === 'REVIEW') ? 'REVIEW' : 'PASS')
  const reason = `Quality:${q} Integrity:${integrity}`
  return { result, reason }
}

async function evaluatePolicies(projectId){
  const project = await Project.findById(projectId)
  if (!project) throw new Error('Project not found')

  // Preconditions
  if (project.dependencyAnalysisStatus !== 'COMPLETED' || project.analysisStatus !== 'VALID' || !project.analyzedAt) {
    return { overall: 'REVIEW', reason: 'Required analysis has not been completed.' }
  }

  const risks = await RiskAnalysis.find({ projectId }).lean()
  const licenses = await License.find({ projectId }).lean()
  const security = evaluateSecurity(project, risks)
  const license = evaluateLicense(project, licenses)
  const sbom = evaluateSBOM(project)

  // determine overall
  let overall = 'PASS'
  const statuses = [security.result, license.result, sbom.result]
  if (statuses.includes('FAIL')) overall = 'FAIL'
  else if (statuses.includes('REVIEW')) overall = 'REVIEW'

  return { overall, policies: { security, license, sbom } }
}

module.exports = { evaluatePolicies, DEFAULTS }
