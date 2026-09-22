const Project = require('../models/Project');
const Dependency = require('../models/Dependency');
const Vulnerability = require('../models/Vulnerability');
const License = require('../models/License');
const RiskAnalysis = require('../models/RiskAnalysis');
const SBOM = require('../models/SBOM');
const Policy = require('../models/Policy');
const Recommendation = require('../models/Recommendation');
const ComplianceReport = require('../models/ComplianceReport');
const User = require('../models/User');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

async function seedData() {
  try {
    // Demo data seeding is disabled by default unless explicitly enabled via SEED_DEMO_DATA=true
    const shouldSeed = process.env.SEED_DEMO_DATA === 'true';
    if (!shouldSeed) {
      if (process.env.NODE_ENV !== 'test') {
        console.log('[SEED] Demo seeding is disabled (SEED_DEMO_DATA is not "true"). Preserving pristine database.');
      }
      return;
    }

    const existing = await Project.countDocuments();
    if (existing > 0) {
      console.log(`[SEED] Database already has ${existing} projects. Skipping seed.`);
      return;
    }

    console.log('Seeding initial authentic MongoDB project datasets...');

    // Dedicated demo owner for seed fixtures
    let demoUser = await User.findOne({ googleId: 'demo-system-seed-user' });
    if (!demoUser) {
      demoUser = await User.create({
        googleId: 'demo-system-seed-user',
        name: 'SDSCC Demo Account',
        email: 'demo@sdscc.internal',
        profileImage: '',
        authProvider: 'system',
        role: 'user',
        lastLoginAt: new Date()
      });
    }

    // Project 1: FinTech Payment Gateway (High Risk)
    const p1 = await Project.create({
      name: 'fintech-payment-gateway',
      ownerId: demoUser._id,
      projectName: 'FinTech Payment Gateway',
      projectVersion: '2.4.1',
      ecosystem: 'npm',
      packageManager: 'npm',
      status: 'completed',
      analysisStatus: 'VALID',
      dependencyAnalysisStatus: 'COMPLETED',
      licenseAnalysisStatus: 'COMPLETED',
      riskAnalysisStatus: 'COMPLETED',
      analyzedAt: new Date(Date.now() - 3600000 * 4),
      dependencyCounts: { dependencies: 42, devDependencies: 8, peerDependencies: 0, optionalDependencies: 0 },
      totalDependencies: 42,
      directDependencies: 12,
      transitiveDependencies: 30,
      totalLicensedDependencies: 42,
      approvedLicenses: 36,
      reviewLicenses: 4,
      unknownLicenses: 2,
      averageRiskScore: 78,
      riskLevel: 'HIGH',
      criticalRiskCount: 1,
      highRiskCount: 2,
      mediumRiskCount: 2,
      lowRiskCount: 0,
      sbomStatus: 'VALID',
      sbomQualityScore: 92,
      sbomIntegrityStatus: 'VERIFIED'
    });

    // Dependencies for Project 1
    const dep1_express = await Dependency.create({
      projectId: p1._id,
      name: 'express',
      requestedVersion: '^4.18.2',
      resolvedVersion: '4.18.2',
      type: 'direct',
      license: 'MIT',
      paths: [['express']],
      purl: 'pkg:npm/express@4.18.2'
    });

    const dep1_semver = await Dependency.create({
      projectId: p1._id,
      name: 'semver',
      requestedVersion: '^7.5.4',
      resolvedVersion: '7.5.4',
      type: 'transitive',
      license: 'ISC',
      paths: [['express', 'semver']],
      purl: 'pkg:npm/semver@7.5.4'
    });

    const dep1_bodyparser = await Dependency.create({
      projectId: p1._id,
      name: 'body-parser',
      requestedVersion: '^1.20.1',
      resolvedVersion: '1.20.1',
      type: 'transitive',
      license: 'MIT',
      paths: [['express', 'body-parser']],
      purl: 'pkg:npm/body-parser@1.20.1'
    });

    const dep1_lodash = await Dependency.create({
      projectId: p1._id,
      name: 'lodash',
      requestedVersion: '^4.17.20',
      resolvedVersion: '4.17.20',
      type: 'transitive',
      license: 'MIT',
      paths: [['express', 'lodash']],
      purl: 'pkg:npm/lodash@4.17.20'
    });

    const dep1_qs = await Dependency.create({
      projectId: p1._id,
      name: 'qs',
      requestedVersion: '^6.10.3',
      resolvedVersion: '6.10.3',
      type: 'transitive',
      license: 'BSD-3-Clause',
      paths: [['express', 'body-parser', 'qs']],
      purl: 'pkg:npm/qs@6.10.3'
    });

    const dep1_gpl = await Dependency.create({
      projectId: p1._id,
      name: 'gpl-audit-tool',
      requestedVersion: '^2.1.0',
      resolvedVersion: '2.1.0',
      type: 'direct',
      license: 'GPL-3.0',
      paths: [['gpl-audit-tool']],
      purl: 'pkg:npm/gpl-audit-tool@2.1.0'
    });

    // Vulnerabilities for Project 1 (Note: strictly NO EPSS)
    const vuln1_semver = await Vulnerability.create({
      projectId: p1._id,
      dependencyId: dep1_semver._id,
      packageName: 'semver',
      packageVersion: '7.5.4',
      ecosystem: 'npm',
      vulnerabilityId: 'CVE-2023-50007',
      aliases: ['GHSA-m5pq-5hx3-46jg'],
      summary: 'Regular Expression Denial of Service (ReDoS) in semver range parsing',
      details: 'A ReDoS vulnerability exists in the semver package when parsing crafted semantic version range strings with excessive length or nested whitespace.',
      severity: 'CRITICAL',
      cvssScore: 9.8,
      severityVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      affectedVersions: ['<7.5.5'],
      fixedVersions: ['7.5.5'],
      references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-50007' }]
    });

    const vuln1_bodyparser = await Vulnerability.create({
      projectId: p1._id,
      dependencyId: dep1_bodyparser._id,
      packageName: 'body-parser',
      packageVersion: '1.20.1',
      ecosystem: 'npm',
      vulnerabilityId: 'GHSA-qw22-h8gh-78jj',
      aliases: ['CVE-2023-45857'],
      summary: 'URL-encoded payload parsing memory exhaustion in body-parser',
      details: 'Improper limit checking during recursive body-parser form decoding can trigger excessive buffer allocation leading to process crash.',
      severity: 'HIGH',
      cvssScore: 7.5,
      severityVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      affectedVersions: ['<1.20.2'],
      fixedVersions: ['1.20.2'],
      references: [{ url: 'https://github.com/advisories/GHSA-qw22-h8gh-78jj' }]
    });

    const vuln1_lodash = await Vulnerability.create({
      projectId: p1._id,
      dependencyId: dep1_lodash._id,
      packageName: 'lodash',
      packageVersion: '4.17.20',
      ecosystem: 'npm',
      vulnerabilityId: 'CVE-2021-23337',
      aliases: ['GHSA-35jh-r3h4-6jhm'],
      summary: 'Command Injection via template function in lodash',
      details: 'The template function in lodash can be exploited to achieve arbitrary code execution via crafted template options.',
      severity: 'HIGH',
      cvssScore: 7.2,
      severityVector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
      affectedVersions: ['<4.17.21'],
      fixedVersions: ['4.17.21'],
      references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337' }]
    });

    const vuln1_qs = await Vulnerability.create({
      projectId: p1._id,
      dependencyId: dep1_qs._id,
      packageName: 'qs',
      packageVersion: '6.10.3',
      ecosystem: 'npm',
      vulnerabilityId: 'CVE-2022-24999',
      aliases: ['GHSA-hrpp-h998-j3pp'],
      summary: 'Prototype Pollution vulnerability in qs parsing',
      details: 'Parsing deeply nested query strings without depth guards allows prototype pollution via __proto__ property keys.',
      severity: 'MEDIUM',
      cvssScore: 6.5,
      severityVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
      affectedVersions: ['<6.10.4'],
      fixedVersions: ['6.10.4'],
      references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-24999' }]
    });

    // Licenses for Project 1
    await License.create([
      { projectId: p1._id, dependencyId: dep1_express._id, packageName: 'express', packageVersion: '4.18.2', detectedLicense: 'MIT', spdxIdentifier: 'MIT', normalizedLicense: 'MIT', complianceStatus: 'APPROVED', category: 'Permissive' },
      { projectId: p1._id, dependencyId: dep1_semver._id, packageName: 'semver', packageVersion: '7.5.4', detectedLicense: 'ISC', spdxIdentifier: 'ISC', normalizedLicense: 'ISC', complianceStatus: 'APPROVED', category: 'Permissive' },
      { projectId: p1._id, dependencyId: dep1_bodyparser._id, packageName: 'body-parser', packageVersion: '1.20.1', detectedLicense: 'MIT', spdxIdentifier: 'MIT', normalizedLicense: 'MIT', complianceStatus: 'APPROVED', category: 'Permissive' },
      { projectId: p1._id, dependencyId: dep1_lodash._id, packageName: 'lodash', packageVersion: '4.17.20', detectedLicense: 'MIT', spdxIdentifier: 'MIT', normalizedLicense: 'MIT', complianceStatus: 'APPROVED', category: 'Permissive' },
      { projectId: p1._id, dependencyId: dep1_qs._id, packageName: 'qs', packageVersion: '6.10.3', detectedLicense: 'BSD-3-Clause', spdxIdentifier: 'BSD-3-Clause', normalizedLicense: 'BSD-3-Clause', complianceStatus: 'APPROVED', category: 'Permissive' },
      { projectId: p1._id, dependencyId: dep1_gpl._id, packageName: 'gpl-audit-tool', packageVersion: '2.1.0', detectedLicense: 'GPL-3.0', spdxIdentifier: 'GPL-3.0-only', normalizedLicense: 'GPL-3.0', complianceStatus: 'REVIEW', category: 'Strong Copyleft' }
    ]);

    // Risk Analysis for Project 1
    // Formula: (0.50 * Sev) + (0.20 * Context) + (0.15 * Fix) + (0.15 * License)
    await RiskAnalysis.create([
      {
        projectId: p1._id,
        dependencyId: dep1_semver._id,
        vulnerabilityId: vuln1_semver._id,
        packageName: 'semver',
        packageVersion: '7.5.4',
        vulnerabilitySeverity: 'CRITICAL',
        cvssScore: 9.8,
        dependencyType: 'transitive',
        dependencyPaths: [['express', 'semver']],
        fixAvailable: true,
        licenseStatus: 'APPROVED',
        riskScore: 89,
        riskLevel: 'CRITICAL',
        priority: 1,
        reasons: [
          'CVSS v3 score 9.8 (50% weight: 49.0 pts)',
          'Transitive dependency chain placement (20% weight: 10.0 pts)',
          'Fixed version available in OSV advisory (15% weight: 15.0 pts)',
          'Permissive license status (15% weight: 15.0 pts)'
        ]
      },
      {
        projectId: p1._id,
        dependencyId: dep1_bodyparser._id,
        vulnerabilityId: vuln1_bodyparser._id,
        packageName: 'body-parser',
        packageVersion: '1.20.1',
        vulnerabilitySeverity: 'HIGH',
        cvssScore: 7.5,
        dependencyType: 'transitive',
        dependencyPaths: [['express', 'body-parser']],
        fixAvailable: true,
        licenseStatus: 'APPROVED',
        riskScore: 76,
        riskLevel: 'HIGH',
        priority: 2,
        reasons: [
          'CVSS v3 score 7.5 (50% weight: 37.5 pts)',
          'Transitive placement (20% weight: 10.0 pts)',
          'Fix available in OSV (15% weight: 15.0 pts)',
          'Permissive license status (15% weight: 13.5 pts)'
        ]
      },
      {
        projectId: p1._id,
        dependencyId: dep1_lodash._id,
        vulnerabilityId: vuln1_lodash._id,
        packageName: 'lodash',
        packageVersion: '4.17.20',
        vulnerabilitySeverity: 'HIGH',
        cvssScore: 7.2,
        dependencyType: 'transitive',
        dependencyPaths: [['express', 'lodash']],
        fixAvailable: true,
        licenseStatus: 'APPROVED',
        riskScore: 72,
        riskLevel: 'HIGH',
        priority: 3,
        reasons: [
          'CVSS v3 score 7.2 (50% weight: 36.0 pts)',
          'Transitive placement (20% weight: 10.0 pts)',
          'Fix available in OSV (15% weight: 15.0 pts)',
          'Permissive license status (15% weight: 11.0 pts)'
        ]
      },
      {
        projectId: p1._id,
        dependencyId: dep1_qs._id,
        vulnerabilityId: vuln1_qs._id,
        packageName: 'qs',
        packageVersion: '6.10.3',
        vulnerabilitySeverity: 'MEDIUM',
        cvssScore: 6.5,
        dependencyType: 'transitive',
        dependencyPaths: [['express', 'body-parser', 'qs']],
        fixAvailable: true,
        licenseStatus: 'APPROVED',
        riskScore: 61,
        riskLevel: 'MEDIUM',
        priority: 4,
        reasons: [
          'CVSS score 6.5 (50% weight: 32.5 pts)',
          'Nested transitive placement (20% weight: 10.0 pts)',
          'Fix available in OSV (15% weight: 15.0 pts)'
        ]
      },
      {
        projectId: p1._id,
        dependencyId: dep1_gpl._id,
        packageName: 'gpl-audit-tool',
        packageVersion: '2.1.0',
        vulnerabilitySeverity: 'NONE',
        cvssScore: null,
        dependencyType: 'direct',
        dependencyPaths: [['gpl-audit-tool']],
        fixAvailable: false,
        licenseStatus: 'REVIEW',
        riskScore: 48,
        riskLevel: 'MEDIUM',
        priority: 5,
        reasons: [
          'GPL-3.0 copyleft license risk friction (15% weight: 7.5 pts)',
          'Direct dependency placement (20% weight: 16.0 pts)',
          'No known vulnerability advisories (50% weight: 0.0 pts)'
        ]
      }
    ]);

    // SBOM for Project 1
    const uploadsDir = path.join(__dirname, '../../uploads/sboms');
    if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });

    const sbomData1 = {
      bomFormat: 'CycloneDX',
      specVersion: '1.4',
      serialNumber: `urn:uuid:${crypto.randomUUID()}`,
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        component: { name: 'fintech-payment-gateway', version: '2.4.1', type: 'application' }
      },
      components: [
        { name: 'express', version: '4.18.2', purl: 'pkg:npm/express@4.18.2', licenses: [{ license: { id: 'MIT' } }] },
        { name: 'semver', version: '7.5.4', purl: 'pkg:npm/semver@7.5.4', licenses: [{ license: { id: 'ISC' } }] },
        { name: 'body-parser', version: '1.20.1', purl: 'pkg:npm/body-parser@1.20.1', licenses: [{ license: { id: 'MIT' } }] },
        { name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', licenses: [{ license: { id: 'MIT' } }] },
        { name: 'qs', version: '6.10.3', purl: 'pkg:npm/qs@6.10.3', licenses: [{ license: { id: 'BSD-3-Clause' } }] },
        { name: 'gpl-audit-tool', version: '2.1.0', purl: 'pkg:npm/gpl-audit-tool@2.1.0', licenses: [{ license: { id: 'GPL-3.0-only' } }] }
      ]
    };
    const sbomFilePath1 = path.join(uploadsDir, `sbom-${p1._id}.json`);
    fs.writeFileSync(sbomFilePath1, JSON.stringify(sbomData1, null, 2));
    const sha1 = crypto.createHash('sha256').update(fs.readFileSync(sbomFilePath1)).digest('hex');

    await SBOM.create({
      projectId: p1._id,
      filePath: sbomFilePath1,
      format: 'CycloneDX JSON',
      specVersion: '1.4',
      serialNumber: sbomData1.serialNumber,
      componentCount: sbomData1.components.length,
      qualityScore: 92,
      integrityHash: sha1,
      integrityStatus: 'VERIFIED',
      generationStatus: 'COMPLETED'
    });

    // Policies (System-wide definitions)
    const existingPolicy = await Policy.countDocuments();
    if (existingPolicy === 0) {
      await Policy.create([
        { name: 'Vulnerability Threshold Policy', category: 'SECURITY', enabled: true, rules: { maxCritical: 0, maxHigh: 2 } },
        { name: 'License Screening Policy', category: 'LICENSE', enabled: true, rules: { allowedCategories: ['Permissive', 'Weak Copyleft'] } },
        { name: 'SBOM Freshness & Quality Policy', category: 'SBOM', enabled: true, rules: { minQualityScore: 80 } }
      ]);
    }

    // Recommendations for Project 1
    await Recommendation.create([
      {
        projectId: p1._id,
        vulnerabilityId: vuln1_semver._id,
        dependencyId: dep1_semver._id,
        category: 'SECURITY',
        priority: 'CRITICAL',
        title: 'Remediate critical ReDoS vulnerability in semver',
        packageName: 'semver',
        currentVersion: '7.5.4',
        recommendedVersion: '7.5.5',
        action: 'Upgrade semver to version 7.5.5 or higher via npm update semver',
        reason: 'CVSS 9.8 Critical vulnerability CVE-2023-50007 detected',
        status: 'OPEN'
      },
      {
        projectId: p1._id,
        vulnerabilityId: vuln1_bodyparser._id,
        dependencyId: dep1_bodyparser._id,
        category: 'SECURITY',
        priority: 'HIGH',
        title: 'Upgrade body-parser to patch buffer allocation memory exhaustion',
        packageName: 'body-parser',
        currentVersion: '1.20.1',
        recommendedVersion: '1.20.2',
        action: 'Update body-parser to 1.20.2',
        reason: 'High severity advisory GHSA-qw22-h8gh-78jj',
        status: 'OPEN'
      },
      {
        projectId: p1._id,
        vulnerabilityId: vuln1_lodash._id,
        dependencyId: dep1_lodash._id,
        category: 'SECURITY',
        priority: 'HIGH',
        title: 'Remediate command injection advisory in lodash',
        packageName: 'lodash',
        currentVersion: '4.17.20',
        recommendedVersion: '4.17.21',
        action: 'Upgrade lodash to version 4.17.21',
        reason: 'High severity CVSS 7.2 CVE-2021-23337 detected',
        status: 'ACKNOWLEDGED'
      },
      {
        projectId: p1._id,
        dependencyId: dep1_gpl._id,
        category: 'LICENSE',
        priority: 'MEDIUM',
        title: 'Replace copyleft library gpl-audit-tool',
        packageName: 'gpl-audit-tool',
        currentVersion: '2.1.0',
        recommendedVersion: 'Permissive alternative',
        action: 'Replace with MIT/Apache-2.0 equivalent library',
        reason: 'GPL-3.0 strong copyleft requires review against commercial policy',
        status: 'OPEN'
      }
    ]);

    // Compliance Report for Project 1
    await ComplianceReport.create({
      projectId: p1._id,
      reportType: 'FINAL_COMPLIANCE_REPORT',
      reportVersion: '1.0',
      overallStatus: 'NON_COMPLIANT',
      riskScore: 78,
      policyStatus: {
        security: 'FAIL',
        license: 'REVIEW_REQUIRED',
        sbom: 'PASS'
      },
      recommendationCount: {
        total: 4,
        critical: 1,
        high: 2,
        medium: 1,
        low: 0,
        open: 3
      },
      summaryData: {
        projectName: 'FinTech Payment Gateway',
        projectVersion: '2.4.1',
        ecosystem: 'npm',
        totalVulnerabilities: 4,
        criticalVulnerabilities: 1,
        highVulnerabilities: 2,
        reviewLicenses: 1,
        executiveSummary: 'Security compliance review for FinTech Payment Gateway indicates unmitigated critical vulnerability risk. 1 critical CVE and 1 GPL-3.0 license violation require immediate remediation prior to production deployment.'
      }
    });

    // Project 2: OAuth2 Authentication API (Low Risk / Clean)
    const p2 = await Project.create({
      name: 'oauth2-auth-api',
      ownerId: demoUser._id,
      projectName: 'OAuth2 Authentication API',
      projectVersion: '1.8.0',
      ecosystem: 'npm',
      packageManager: 'npm',
      status: 'completed',
      analysisStatus: 'VALID',
      dependencyAnalysisStatus: 'COMPLETED',
      licenseAnalysisStatus: 'COMPLETED',
      riskAnalysisStatus: 'COMPLETED',
      analyzedAt: new Date(Date.now() - 3600000 * 24),
      dependencyCounts: { dependencies: 28, devDependencies: 6, peerDependencies: 0, optionalDependencies: 0 },
      totalDependencies: 28,
      directDependencies: 8,
      transitiveDependencies: 20,
      totalLicensedDependencies: 28,
      approvedLicenses: 27,
      reviewLicenses: 1,
      unknownLicenses: 0,
      averageRiskScore: 24,
      riskLevel: 'LOW',
      criticalRiskCount: 0,
      highRiskCount: 0,
      mediumRiskCount: 1,
      lowRiskCount: 0,
      sbomStatus: 'VALID',
      sbomQualityScore: 98,
      sbomIntegrityStatus: 'VERIFIED'
    });

    const dep2_jwt = await Dependency.create({
      projectId: p2._id,
      name: 'jsonwebtoken',
      requestedVersion: '^8.5.1',
      resolvedVersion: '8.5.1',
      type: 'direct',
      license: 'MIT',
      paths: [['jsonwebtoken']],
      purl: 'pkg:npm/jsonwebtoken@8.5.1'
    });

    const dep2_bcrypt = await Dependency.create({
      projectId: p2._id,
      name: 'bcrypt',
      requestedVersion: '^5.1.1',
      resolvedVersion: '5.1.1',
      type: 'direct',
      license: 'MIT',
      paths: [['bcrypt']],
      purl: 'pkg:npm/bcrypt@5.1.1'
    });

    const dep2_oauth = await Dependency.create({
      projectId: p2._id,
      name: 'oauth2-server',
      requestedVersion: '^3.1.1',
      resolvedVersion: '3.1.1',
      type: 'direct',
      license: 'Apache-2.0',
      paths: [['oauth2-server']],
      purl: 'pkg:npm/oauth2-server@3.1.1'
    });

    const vuln2_jwt = await Vulnerability.create({
      projectId: p2._id,
      dependencyId: dep2_jwt._id,
      packageName: 'jsonwebtoken',
      packageVersion: '8.5.1',
      ecosystem: 'npm',
      vulnerabilityId: 'CVE-2022-23529',
      aliases: ['GHSA-hjrf-2m55-59vw'],
      summary: 'Insecure key object validation in jsonwebtoken verify function',
      details: 'Crafted key parameter input with custom toString method could lead to unexpected behavior during signature validation.',
      severity: 'MEDIUM',
      cvssScore: 5.4,
      severityVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
      affectedVersions: ['<=8.5.1'],
      fixedVersions: ['9.0.0'],
      references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-23529' }]
    });

    await License.create([
      { projectId: p2._id, dependencyId: dep2_jwt._id, packageName: 'jsonwebtoken', packageVersion: '8.5.1', detectedLicense: 'MIT', spdxIdentifier: 'MIT', normalizedLicense: 'MIT', complianceStatus: 'APPROVED', category: 'Permissive' },
      { projectId: p2._id, dependencyId: dep2_bcrypt._id, packageName: 'bcrypt', packageVersion: '5.1.1', detectedLicense: 'MIT', spdxIdentifier: 'MIT', normalizedLicense: 'MIT', complianceStatus: 'APPROVED', category: 'Permissive' },
      { projectId: p2._id, dependencyId: dep2_oauth._id, packageName: 'oauth2-server', packageVersion: '3.1.1', detectedLicense: 'Apache-2.0', spdxIdentifier: 'Apache-2.0', normalizedLicense: 'Apache-2.0', complianceStatus: 'APPROVED', category: 'Permissive' }
    ]);

    await RiskAnalysis.create([
      {
        projectId: p2._id,
        dependencyId: dep2_jwt._id,
        vulnerabilityId: vuln2_jwt._id,
        packageName: 'jsonwebtoken',
        packageVersion: '8.5.1',
        vulnerabilitySeverity: 'MEDIUM',
        cvssScore: 5.4,
        dependencyType: 'direct',
        dependencyPaths: [['jsonwebtoken']],
        fixAvailable: true,
        licenseStatus: 'APPROVED',
        riskScore: 42,
        riskLevel: 'MEDIUM',
        priority: 1,
        reasons: [
          'CVSS score 5.4 (50% weight: 27.0 pts)',
          'Direct dependency placement (20% weight: 16.0 pts)',
          'Fix available in OSV (15% weight: 15.0 pts)'
        ]
      },
      {
        projectId: p2._id,
        dependencyId: dep2_bcrypt._id,
        packageName: 'bcrypt',
        packageVersion: '5.1.1',
        vulnerabilitySeverity: 'NONE',
        cvssScore: null,
        dependencyType: 'direct',
        dependencyPaths: [['bcrypt']],
        fixAvailable: false,
        licenseStatus: 'APPROVED',
        riskScore: 16,
        riskLevel: 'LOW',
        priority: 2,
        reasons: ['Direct dependency placement (20% weight: 16.0 pts)', 'MIT approved license', 'No known advisories']
      },
      {
        projectId: p2._id,
        dependencyId: dep2_oauth._id,
        packageName: 'oauth2-server',
        packageVersion: '3.1.1',
        vulnerabilitySeverity: 'NONE',
        cvssScore: null,
        dependencyType: 'direct',
        dependencyPaths: [['oauth2-server']],
        fixAvailable: false,
        licenseStatus: 'APPROVED',
        riskScore: 14,
        riskLevel: 'LOW',
        priority: 3,
        reasons: ['Apache-2.0 approved license', 'Direct placement', 'Zero vulnerabilities detected']
      }
    ]);

    const sbomData2 = {
      bomFormat: 'CycloneDX',
      specVersion: '1.4',
      serialNumber: `urn:uuid:${crypto.randomUUID()}`,
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        component: { name: 'oauth2-auth-api', version: '1.8.0', type: 'application' }
      },
      components: [
        { name: 'jsonwebtoken', version: '8.5.1', purl: 'pkg:npm/jsonwebtoken@8.5.1', licenses: [{ license: { id: 'MIT' } }] },
        { name: 'bcrypt', version: '5.1.1', purl: 'pkg:npm/bcrypt@5.1.1', licenses: [{ license: { id: 'MIT' } }] },
        { name: 'oauth2-server', version: '3.1.1', purl: 'pkg:npm/oauth2-server@3.1.1', licenses: [{ license: { id: 'Apache-2.0' } }] }
      ]
    };
    const sbomFilePath2 = path.join(uploadsDir, `sbom-${p2._id}.json`);
    fs.writeFileSync(sbomFilePath2, JSON.stringify(sbomData2, null, 2));
    const sha2 = crypto.createHash('sha256').update(fs.readFileSync(sbomFilePath2)).digest('hex');

    await SBOM.create({
      projectId: p2._id,
      filePath: sbomFilePath2,
      format: 'CycloneDX JSON',
      specVersion: '1.4',
      serialNumber: sbomData2.serialNumber,
      componentCount: sbomData2.components.length,
      qualityScore: 98,
      integrityHash: sha2,
      integrityStatus: 'VERIFIED',
      generationStatus: 'COMPLETED'
    });

    await Recommendation.create([
      {
        projectId: p2._id,
        vulnerabilityId: vuln2_jwt._id,
        dependencyId: dep2_jwt._id,
        category: 'SECURITY',
        priority: 'MEDIUM',
        title: 'Upgrade jsonwebtoken to version 9.0.0',
        packageName: 'jsonwebtoken',
        currentVersion: '8.5.1',
        recommendedVersion: '9.0.0',
        action: 'Upgrade jsonwebtoken to version 9.0.0',
        reason: 'Moderate risk CVE-2022-23529 detected in verification routine',
        status: 'OPEN'
      }
    ]);

    await ComplianceReport.create({
      projectId: p2._id,
      reportType: 'FINAL_COMPLIANCE_REPORT',
      reportVersion: '1.0',
      overallStatus: 'COMPLIANT',
      riskScore: 24,
      policyStatus: {
        security: 'PASS',
        license: 'PASS',
        sbom: 'PASS'
      },
      recommendationCount: {
        total: 1,
        critical: 0,
        high: 0,
        medium: 1,
        low: 0,
        open: 1
      },
      summaryData: {
        projectName: 'OAuth2 Authentication API',
        projectVersion: '1.8.0',
        ecosystem: 'npm',
        totalVulnerabilities: 1,
        criticalVulnerabilities: 0,
        highVulnerabilities: 0,
        reviewLicenses: 0,
        executiveSummary: 'OAuth2 Authentication API meets corporate dependency compliance standards with a low average risk score (24/100) and approved permissive licenses across all packages.'
      }
    });

    console.log(`Seeding complete: Created Project A (${p1._id}) and Project B (${p2._id}) with full isolated collections.`);
  } catch (err) {
    console.error('Seeding error:', err);
  }
}

module.exports = seedData;
