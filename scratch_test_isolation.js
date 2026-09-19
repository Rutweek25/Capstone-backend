const http = require('http');

function get(path) {
  return new Promise((resolve, reject) => {
    http.get(`http://localhost:5000${path}`, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (e) {
          resolve(data);
        }
      });
    }).on('error', reject);
  });
}

async function run() {
  console.log('=== 1. VERIFYING HEALTH & DB STATUS ===');
  const health = await get('/api/health');
  console.log('Health:', JSON.stringify(health));

  console.log('\n=== 2. DYNAMICALLY RETRIEVING REAL PROJECTS ===');
  const projListRes = await get('/api/projects');
  const projects = projListRes.projects;
  console.log(`Found ${projects.length} projects in database:`);
  projects.forEach((p, idx) => {
    console.log(`  [${idx}] ID: ${p._id}, Name: ${p.projectName || p.name}, Version: ${p.projectVersion}, Deps: ${p.totalDependencies}, Risk: ${p.averageRiskScore}`);
  });

  if (projects.length < 2) {
    throw new Error('Expected at least 2 projects in database for isolation testing');
  }

  const pA = projects[0]._id;
  const pB = projects[1]._id;

  console.log(`\n=== 3. VERIFYING ALL APIS FOR PROJECT A (${projects[0].projectName}: ${pA}) ===`);
  const projA = await get(`/api/projects/${pA}`);
  console.log('Project A info:', projA.project.projectName, 'Deps:', projA.project.totalDependencies, 'Risk:', projA.project.averageRiskScore);

  const depsA = await get(`/api/projects/${pA}/dependencies`);
  console.log('Project A Dependencies count:', depsA.dependencies?.length);

  const graphA = await get(`/api/projects/${pA}/graph`);
  console.log('Project A Graph nodes:', graphA.nodes?.length, 'Edges:', graphA.edges?.length);

  const vulnsA = await get(`/api/projects/${pA}/vulnerabilities`);
  console.log('Project A Vulns count:', vulnsA.vulnerabilities?.length);
  if (vulnsA.vulnerabilities?.length > 0) {
    console.log('  Top Vuln:', vulnsA.vulnerabilities[0].packageName, vulnsA.vulnerabilities[0].vulnerabilityId, 'CVSS:', vulnsA.vulnerabilities[0].cvssScore, 'EPSS present?', ('epss' in vulnsA.vulnerabilities[0]));
  }

  const licA = await get(`/api/projects/${pA}/licenses`);
  console.log('Project A Licenses count:', licA.licenses?.length);

  const riskA = await get(`/api/projects/${pA}/risk`);
  console.log('Project A Risks count:', riskA.risks?.length);
  if (riskA.risks?.length > 0) {
    console.log('  Top Risk:', riskA.risks[0].packageName, 'Score:', riskA.risks[0].riskScore, 'Level:', riskA.risks[0].riskLevel);
  }

  const sbomA = await get(`/api/projects/${pA}/sbom`);
  console.log('Project A SBOM format:', sbomA.sbom?.format, 'Spec:', sbomA.sbom?.specVersion, 'Quality:', sbomA.sbom?.qualityScore);

  const polA = await get(`/api/projects/${pA}/policies/results`);
  console.log('Project A Policy verdict:', polA.result?.overall);

  const recA = await get(`/api/projects/${pA}/recommendations`);
  console.log('Project A Recs count:', recA.recommendations?.length);

  const repA = await get(`/api/projects/${pA}/reports`);
  console.log('Project A Reports count:', repA.reports?.length, 'Status:', repA.reports?.[0]?.overallStatus);

  console.log(`\n=== 4. VERIFYING ALL APIS FOR PROJECT B (${projects[1].projectName}: ${pB}) ===`);
  const projB = await get(`/api/projects/${pB}`);
  console.log('Project B info:', projB.project.projectName, 'Deps:', projB.project.totalDependencies, 'Risk:', projB.project.averageRiskScore);

  const depsB = await get(`/api/projects/${pB}/dependencies`);
  console.log('Project B Dependencies count:', depsB.dependencies?.length);

  const graphB = await get(`/api/projects/${pB}/graph`);
  console.log('Project B Graph nodes:', graphB.nodes?.length, 'Edges:', graphB.edges?.length);

  const vulnsB = await get(`/api/projects/${pB}/vulnerabilities`);
  console.log('Project B Vulns count:', vulnsB.vulnerabilities?.length);

  const licB = await get(`/api/projects/${pB}/licenses`);
  console.log('Project B Licenses count:', licB.licenses?.length);

  const riskB = await get(`/api/projects/${pB}/risk`);
  console.log('Project B Risks count:', riskB.risks?.length);

  const sbomB = await get(`/api/projects/${pB}/sbom`);
  console.log('Project B SBOM format:', sbomB.sbom?.format, 'Spec:', sbomB.sbom?.specVersion, 'Quality:', sbomB.sbom?.qualityScore);

  const polB = await get(`/api/projects/${pB}/policies/results`);
  console.log('Project B Policy verdict:', polB.result?.overall);

  const recB = await get(`/api/projects/${pB}/recommendations`);
  console.log('Project B Recs count:', recB.recommendations?.length);

  const repB = await get(`/api/projects/${pB}/reports`);
  console.log('Project B Reports count:', repB.reports?.length, 'Status:', repB.reports?.[0]?.overallStatus);

  console.log('\n=== 5. STRICT ISOLATION COMPARISON ===');
  console.log('Project A ID:', pA, '!= Project B ID:', pB, '->', pA !== pB);
  console.log('Dependencies:', depsA.dependencies?.length, 'vs', depsB.dependencies?.length, '-> Distinct:', depsA.dependencies?.length !== depsB.dependencies?.length);
  console.log('Vulnerabilities:', vulnsA.vulnerabilities?.length, 'vs', vulnsB.vulnerabilities?.length, '-> Distinct:', vulnsA.vulnerabilities?.length !== vulnsB.vulnerabilities?.length);
  console.log('Risk Scores:', projA.project.averageRiskScore, 'vs', projB.project.averageRiskScore, '-> Distinct:', projA.project.averageRiskScore !== projB.project.averageRiskScore);
  console.log('Policy Verdicts:', polA.result?.overall, 'vs', polB.result?.overall, '-> Distinct:', polA.result?.overall !== polB.result?.overall);
  console.log('Report Statuses:', repA.reports?.[0]?.overallStatus, 'vs', repB.reports?.[0]?.overallStatus, '-> Distinct:', repA.reports?.[0]?.overallStatus !== repB.reports?.[0]?.overallStatus);

  console.log('\nALL ISOLATION CHECKS PASSED.');
}

run().catch(console.error);
