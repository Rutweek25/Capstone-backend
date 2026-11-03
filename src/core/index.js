'use strict'
module.exports = {
  ...require('./lockfileGraph'),
  ...require('./graphMetrics'),
  cvss: require('./cvss'),
  osv: require('./osv'),
  spdx: require('./spdx'),
  risk: require('./risk'),
  policy: require('./policy'),
  sbom: require('./sbom'),
  sbomQuality: require('./sbomQuality'),
  remediation: require('./remediation'),
  ...require('./analyze')
}
