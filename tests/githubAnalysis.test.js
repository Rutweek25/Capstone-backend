process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'test-secret-key-for-sdscc-unit-tests-2026';
process.env.DEMO_MODE = 'true';

const fs = require('fs');
const path = require('path');
const yazl = require('yazl');

if (fs.existsSync('D:\\')) {
  process.env.MONGOMS_DOWNLOAD_DIR = 'D:\\mongodb-binaries';
  process.env.MONGOMS_TMPDIR = 'D:\\mongodb-temp';
}

const request = require('supertest');
const mongoose = require('mongoose');
const { MongoMemoryServer } = require('mongodb-memory-server');
const app = require('../src/app');
const User = require('../src/models/User');
const Session = require('../src/models/Session');
const Project = require('../src/models/Project');
const { validateAndNormalizeGithubUrl, validateBranchName } = require('../src/services/github/githubValidator');
const githubService = require('../src/services/github/githubService');

// Helper to construct in-memory test zip containing a valid package.json
function createMockRepositoryZip(destPath) {
  return new Promise((resolve, reject) => {
    const zipfile = new yazl.ZipFile();
    const pkgContent = JSON.stringify({
      name: 'github-test-target',
      version: '1.2.0',
      description: 'Mock GitHub package for static analysis',
      dependencies: {
        'semver': '7.5.4',
        'ms': '2.1.3'
      },
      devDependencies: {
        'mocha': '10.2.0'
      }
    }, null, 2);

    zipfile.addBuffer(Buffer.from(pkgContent), 'github-test-target-main/package.json');
    const writeStream = fs.createWriteStream(destPath);
    zipfile.outputStream.pipe(writeStream).on('close', resolve).on('error', reject);
    zipfile.end();
  });
}

describe('SDSCC GitHub Repository Source Adapter & Security Test Suite', () => {
  let mongoServer;
  let userA, userB;
  let sessionCookieA, sessionCookieB;
  let mockZipPath;

  jest.setTimeout(60000);

  beforeAll(async () => {
    const createOptions = {};
    if (fs.existsSync('D:\\')) {
      const dbDir = 'D:\\mongodb-temp\\db-github-test';
      if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
      createOptions.instance = { dbPath: dbDir };
    }
    mongoServer = await MongoMemoryServer.create(createOptions);
    await mongoose.connect(mongoServer.getUri('sdscc_github_test'), {
      useNewUrlParser: true,
      useUnifiedTopology: true
    });

    await User.deleteMany({});
    await Session.deleteMany({});
    await Project.deleteMany({});

    userA = await User.create({
      googleId: 'google-sub-gh-alpha-1',
      name: 'Alice GitHub Lead',
      email: 'alice.gh@enterprise.com',
      profileImage: '',
      authProvider: 'google',
      role: 'user'
    });

    userB = await User.create({
      googleId: 'google-sub-gh-beta-2',
      name: 'Bob GitHub Auditor',
      email: 'bob.gh@enterprise.com',
      profileImage: '',
      authProvider: 'google',
      role: 'user'
    });

    const jwt = require('jsonwebtoken');
    const crypto = require('crypto');

    const makeSession = async (user) => {
      const sessionId = crypto.randomBytes(32).toString('hex');
      await Session.create({
        sessionId,
        userId: user._id,
        revoked: false,
        expiresAt: new Date(Date.now() + 24 * 3600 * 1000)
      });
      const token = jwt.sign({ sessionId, userId: user._id.toString() }, process.env.SESSION_SECRET);
      return `sdscc_session=${token}; Path=/; HttpOnly`;
    };

    sessionCookieA = await makeSession(userA);
    sessionCookieB = await makeSession(userB);

    // Create a mock repo zip file for tests
    const tempDir = path.join(__dirname, '../temp');
    if (!fs.existsSync(tempDir)) fs.mkdirSync(tempDir, { recursive: true });
    mockZipPath = path.join(tempDir, `mock-repo-${Date.now()}.zip`);
    await createMockRepositoryZip(mockZipPath);
  });

  afterAll(async () => {
    try {
      if (fs.existsSync(mockZipPath)) await fs.promises.unlink(mockZipPath);
    } catch (e) {}
    await mongoose.disconnect();
    if (mongoServer) await mongoServer.stop();
  });

  // --- UNIT TESTS: GitHub URL & Branch Validation ---
  describe('1. GitHub URL & Branch Validator (Static & Strict)', () => {
    it('accepts and normalizes valid GitHub HTTPS URLs', () => {
      const res1 = validateAndNormalizeGithubUrl('https://github.com/expressjs/express');
      expect(res1.isValid).toBe(true);
      expect(res1.normalizedUrl).toBe('https://github.com/expressjs/express');
      expect(res1.owner).toBe('expressjs');
      expect(res1.repo).toBe('express');

      const res2 = validateAndNormalizeGithubUrl('https://github.com/lodash/lodash.git');
      expect(res2.isValid).toBe(true);
      expect(res2.normalizedUrl).toBe('https://github.com/lodash/lodash');
      expect(res2.repo).toBe('lodash');
    });

    it('rejects arbitrary external URLs and unsupported git providers', () => {
      expect(validateAndNormalizeGithubUrl('https://gitlab.com/owner/repo').isValid).toBe(false);
      expect(validateAndNormalizeGithubUrl('https://bitbucket.org/owner/repo').isValid).toBe(false);
      expect(validateAndNormalizeGithubUrl('https://evil.com/github.com/owner/repo').isValid).toBe(false);
    });

    it('rejects localhost, private IP addresses, and file URLs', () => {
      expect(validateAndNormalizeGithubUrl('http://localhost:5000/repo').isValid).toBe(false);
      expect(validateAndNormalizeGithubUrl('http://127.0.0.1/repo').isValid).toBe(false);
      expect(validateAndNormalizeGithubUrl('file:///etc/passwd').isValid).toBe(false);
      expect(validateAndNormalizeGithubUrl('ftp://github.com/owner/repo').isValid).toBe(false);
    });

    it('rejects path traversal or malformed repo strings', () => {
      expect(validateAndNormalizeGithubUrl('https://github.com/../repo').isValid).toBe(false);
      expect(validateAndNormalizeGithubUrl('https://github.com/owner/..').isValid).toBe(false);
      expect(validateAndNormalizeGithubUrl('not-a-url').isValid).toBe(false);
    });

    it('validates branch names and rejects command injection attempts', () => {
      expect(validateBranchName('main').isValid).toBe(true);
      expect(validateBranchName('feature/auth-v2').isValid).toBe(true);
      expect(validateBranchName('release-1.0.0').isValid).toBe(true);
      expect(validateBranchName('').branch).toBe(null);

      expect(validateBranchName('main; rm -rf /').isValid).toBe(false);
      expect(validateBranchName('main && cat /etc/passwd').isValid).toBe(false);
      expect(validateBranchName('`id`').isValid).toBe(false);
      expect(validateBranchName('main..evil').isValid).toBe(false);
    });
  });

  // --- INTEGRATION TESTS: GitHub Analysis API ---
  describe('2. GitHub Analysis API & Ingestion (Mocked External Calls)', () => {
    let spyFetchInfo;
    let spyResolveCommit;
    let spyDownload;

    beforeEach(() => {
      // Mock GitHub external API calls to keep test suite fast, offline & deterministic
      spyFetchInfo = jest.spyOn(githubService, 'fetchRepositoryInfo').mockImplementation(async (owner, repo) => ({
        owner,
        repo,
        defaultBranch: 'main',
        sizeKb: 1024,
        isPrivate: false
      }));

      spyResolveCommit = jest.spyOn(githubService, 'resolveCommitSha').mockImplementation(async (owner, repo, branch) => {
        if (branch === 'non-existent') {
          const err = new Error(`Branch '${branch}' was not found.`);
          err.status = 404;
          throw err;
        }
        return 'c0ffee1234567890abcdef1234567890abcdef12';
      });

      spyDownload = jest.spyOn(githubService, 'downloadAndExtractRepository').mockImplementation(async (owner, repo, commitSha) => {
        const { extractZipSecure } = require('../src/utils/zipUtils');
        const tempWorkspace = path.join(__dirname, `../temp/gh-test-${Date.now()}`);
        await fs.promises.mkdir(tempWorkspace, { recursive: true });
        await extractZipSecure(mockZipPath, tempWorkspace);
        return { workspaceDir: tempWorkspace, archivePath: mockZipPath };
      });
    });

    afterEach(() => {
      jest.restoreAllMocks();
    });

    it('rejects unauthenticated requests with 401', async () => {
      const res = await request(app)
        .post('/api/projects/from-github')
        .send({
          repositoryUrl: 'https://github.com/expressjs/express'
        });
      expect(res.status).toBe(401);
    });

    it('validates repository and resolves default branch via /api/projects/github/validate', async () => {
      const res = await request(app)
        .post('/api/projects/github/validate')
        .set('Cookie', sessionCookieA)
        .send({
          repositoryUrl: 'https://github.com/expressjs/express'
        });

      expect(res.status).toBe(200);
      expect(res.body.valid).toBe(true);
      expect(res.body.owner).toBe('expressjs');
      expect(res.body.repo).toBe('express');
      expect(res.body.defaultBranch).toBe('main');
      expect(res.body.commitSha).toBe('c0ffee1234567890abcdef1234567890abcdef12');
    });

    it('creates GitHub project for User A with sourceType="github" and server-assigned ownerId', async () => {
      const res = await request(app)
        .post('/api/projects/from-github')
        .set('Cookie', sessionCookieA)
        .send({
          repositoryUrl: 'https://github.com/expressjs/express',
          branch: 'main',
          ownerId: 'attacker-client-injected-id' // MUST BE IGNORED
        });

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.project).toBeDefined();

      const created = res.body.project;
      expect(created.sourceType).toBe('github');
      expect(created.ownerId.toString()).toBe(userA._id.toString());
      expect(created.ownerId.toString()).not.toBe('attacker-client-injected-id');
      expect(created.github.repositoryUrl).toBe('https://github.com/expressjs/express');
      expect(created.github.commitSha).toBe('c0ffee1234567890abcdef1234567890abcdef12');
      expect(created.github.branch).toBe('main');

      // Verify common analysis pipeline executed on GitHub project
      expect(created.dependencyAnalysisStatus).toBe('COMPLETED');
      expect(created.totalDependencies).toBeGreaterThan(0);
    });

    it('detects duplicate repository commit for the same user', async () => {
      const res = await request(app)
        .post('/api/projects/from-github')
        .set('Cookie', sessionCookieA)
        .send({
          repositoryUrl: 'https://github.com/expressjs/express',
          branch: 'main'
        });

      expect(res.status).toBe(200);
      expect(res.body.duplicate).toBe(true);
      expect(res.body.message).toContain('already been analyzed');
      expect(res.body.existingProjectId).toBeDefined();
    });

    it('allows re-analysis when forceReanalyze=true', async () => {
      const res = await request(app)
        .post('/api/projects/from-github')
        .set('Cookie', sessionCookieA)
        .send({
          repositoryUrl: 'https://github.com/expressjs/express',
          branch: 'main',
          forceReanalyze: true
        });

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
    });
  });

  // --- MULTI-TENANCY & CROSS-USER ISOLATION (Correction 6) ---
  describe('3. User A → GitHub Project → User B Cross-User Isolation Test', () => {
    let projectAId;

    beforeAll(async () => {
      // Find the project created by User A
      const proj = await Project.findOne({ ownerId: userA._id, sourceType: 'github' });
      projectAId = proj._id.toString();
    });

    it('User A can access their own GitHub project details', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectAId}`)
        .set('Cookie', sessionCookieA);

      expect(res.status).toBe(200);
      expect(res.body.project._id.toString()).toBe(projectAId);
      expect(res.body.project.sourceType).toBe('github');
    });

    it('User B is blocked with 404 when directly requesting User A GitHub project (Anti-Enumeration)', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectAId}`)
        .set('Cookie', sessionCookieB);

      // Must return 404 Not Found to prevent tenant discovery
      expect(res.status).toBe(404);
      expect(res.body.project).toBeUndefined();
    });

    it('User B is blocked with 404 on all sub-resource APIs for User A GitHub project', async () => {
      const endpoints = [
        `/api/projects/${projectAId}/dependencies`,
        `/api/projects/${projectAId}/dependencies/graph`,
        `/api/projects/${projectAId}/vulnerabilities`,
        `/api/projects/${projectAId}/licenses`,
        `/api/projects/${projectAId}/risk`,
        `/api/projects/${projectAId}/sbom`,
        `/api/projects/${projectAId}/policies`,
        `/api/projects/${projectAId}/recommendations`,
        `/api/projects/${projectAId}/compliance-report`
      ];

      for (const ep of endpoints) {
        const res = await request(app)
          .get(ep)
          .set('Cookie', sessionCookieB);
        expect(res.status).toBe(404);
      }
    });

    it('User B project fleet listing does NOT include User A GitHub project', async () => {
      const res = await request(app)
        .get('/api/projects')
        .set('Cookie', sessionCookieB);

      expect(res.status).toBe(200);
      const bProjectIds = res.body.projects.map(p => p._id.toString());
      expect(bProjectIds).not.toContain(projectAId);
    });
  });
});
