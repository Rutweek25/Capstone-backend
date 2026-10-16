process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'test-secret-key-for-sdscc-unit-tests-2026';
process.env.DEMO_MODE = 'true';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const request = require('supertest');
const mongoose = require('mongoose');
const { MongoMemoryServer } = require('mongodb-memory-server');
const yazl = require('yazl');

const app = require('../src/app');
const User = require('../src/models/User');
const Session = require('../src/models/Session');
const Project = require('../src/models/Project');

function createZipBuffer(entries) {
  return new Promise((resolve, reject) => {
    const zipfile = new yazl.ZipFile();
    for (const e of entries) {
      if (e.content != null) {
        zipfile.addBuffer(Buffer.from(e.content), e.name);
      } else {
        zipfile.addEmptyDirectory(e.name);
      }
    }
    zipfile.end();
    const bufs = [];
    zipfile.outputStream.on('data', chunk => bufs.push(chunk));
    zipfile.outputStream.on('end', () => resolve(Buffer.concat(bufs)));
    zipfile.outputStream.on('error', reject);
  });
}

describe('Project Upload & Analysis Pipeline Integration Test Suite', () => {
  let mongoServer;
  let testUser, unauthorizedUser;
  let userCookie, unauthorizedCookie;

  jest.setTimeout(60000);

  beforeAll(async () => {
    mongoServer = await MongoMemoryServer.create();
    await mongoose.connect(mongoServer.getUri('sdscc_upload_analysis_test'), {
      useNewUrlParser: true,
      useUnifiedTopology: true
    });

    testUser = await User.create({
      googleId: 'test-user-google-123',
      name: 'Test Engineer',
      email: 'engineer@example.com',
      authProvider: 'google',
      role: 'user'
    });

    unauthorizedUser = await User.create({
      googleId: 'unauthorized-user-456',
      name: 'Other User',
      email: 'other@example.com',
      authProvider: 'google',
      role: 'user'
    });

    const jwt = require('jsonwebtoken');

    const createSession = async (user) => {
      const sessionId = crypto.randomBytes(32).toString('hex');
      await Session.create({
        sessionId,
        userId: user._id,
        expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
        revoked: false
      });
      const token = jwt.sign(
        { sessionId, userId: user._id },
        process.env.SESSION_SECRET,
        { expiresIn: '1d' }
      );
      return `sdscc_session=${token}`;
    };

    userCookie = await createSession(testUser);
    unauthorizedCookie = await createSession(unauthorizedUser);
  });

  afterAll(async () => {
    await mongoose.disconnect();
    if (mongoServer) await mongoServer.stop();
  });

  describe('1. Unauthenticated & Unauthorized Protections', () => {
    it('rejects upload without authentication', async () => {
      const res = await request(app)
        .post('/api/projects/upload')
        .attach('file', Buffer.from('dummy'), 'test.zip');
      expect(res.status).toBe(401);
    });

    it('rejects analysis without authentication', async () => {
      const dummyId = new mongoose.Types.ObjectId();
      const res = await request(app)
        .post(`/api/projects/${dummyId}/analyze`);
      expect(res.status).toBe(401);
    });

    it('returns 404 for non-existent project analysis', async () => {
      const missingId = new mongoose.Types.ObjectId();
      const res = await request(app)
        .post(`/api/projects/${missingId}/analyze`)
        .set('Cookie', [userCookie]);
      expect(res.status).toBe(404);
      expect(res.body.message).toContain('not found');
    });

    it('returns 404 when user attempts to analyze another user\'s project', async () => {
      const otherProject = await Project.create({
        name: 'Secret Project',
        originalFileName: 'secret.zip',
        ownerId: unauthorizedUser._id,
        status: 'uploaded',
        analysisStatus: 'pending'
      });

      const res = await request(app)
        .post(`/api/projects/${otherProject._id}/analyze`)
        .set('Cookie', [userCookie]);
      expect(res.status).toBe(404);
      expect(res.body.message).toBe('Project not found');
    });

    it('returns 404 for invalid non-ObjectId project ID format', async () => {
      const res = await request(app)
        .post('/api/projects/invalid-id-format/analyze')
        .set('Cookie', [userCookie]);
      expect(res.status).toBe(404);
    });
  });

  describe('2. Manifest Validation & Error Handling (HTTP 400)', () => {
    it('returns HTTP 400 with MANIFEST_NOT_FOUND when ZIP contains no package.json', async () => {
      const zipBuf = await createZipBuffer([
        { name: 'style.css', content: 'body { color: red; }' },
        { name: 'index.html', content: '<html><body>Hello</body></html>' }
      ]);

      const uploadRes = await request(app)
        .post('/api/projects/upload')
        .set('Cookie', [userCookie])
        .attach('file', zipBuf, 'static-website.zip');
      expect(uploadRes.status).toBe(201);
      const projectId = uploadRes.body.project._id;

      const analyzeRes = await request(app)
        .post(`/api/projects/${projectId}/analyze`)
        .set('Cookie', [userCookie]);
      expect(analyzeRes.status).toBe(400);
      expect(analyzeRes.body.code).toBe('MANIFEST_NOT_FOUND');
      expect(analyzeRes.body.message).toContain('package.json not found');
    });

    it('returns HTTP 400 when ZIP contains corrupted/invalid archive data', async () => {
      const corruptedBuf = Buffer.from('PK\x03\x04ThisIsNotAValidZipArchiveContent');

      const uploadRes = await request(app)
        .post('/api/projects/upload')
        .set('Cookie', [userCookie])
        .attach('file', corruptedBuf, 'corrupt.zip');
      expect(uploadRes.status).toBe(201);
      const projectId = uploadRes.body.project._id;

      const analyzeRes = await request(app)
        .post(`/api/projects/${projectId}/analyze`)
        .set('Cookie', [userCookie]);
      expect(analyzeRes.status).toBe(400);
      expect(analyzeRes.body.code).toBe('EXTRACTION_FAILED');
    });
  });

  describe('3. Successful Analysis Pipeline Execution', () => {
    it('successfully uploads and analyzes root package.json archive', async () => {
      const pkgJson = JSON.stringify({
        name: 'sample-express-app',
        version: '1.0.0',
        dependencies: {
          'lodash': '^4.17.21'
        }
      });
      const zipBuf = await createZipBuffer([
        { name: 'package.json', content: pkgJson }
      ]);

      const uploadRes = await request(app)
        .post('/api/projects/upload')
        .set('Cookie', [userCookie])
        .attach('file', zipBuf, 'sample-app.zip');
      expect(uploadRes.status).toBe(201);
      const projectId = uploadRes.body.project._id;

      const analyzeRes = await request(app)
        .post(`/api/projects/${projectId}/analyze`)
        .set('Cookie', [userCookie]);
      expect(analyzeRes.status).toBe(200);
      expect(analyzeRes.body.project).toBeDefined();
      expect(analyzeRes.body.project.analysisStatus).toBe('VALID');
      expect(analyzeRes.body.project.projectName).toBe('sample-express-app');
      expect(analyzeRes.body.project.totalDependencies).toBeGreaterThanOrEqual(1);
    });

    it('successfully analyzes nested project archive with lockfile', async () => {
      const pkgJson = JSON.stringify({
        name: 'nested-webapp',
        version: '1.2.0',
        dependencies: {
          'debug': '^4.3.4'
        }
      });
      const lockJson = JSON.stringify({
        name: 'nested-webapp',
        version: '1.2.0',
        lockfileVersion: 2,
        packages: {
          '': { name: 'nested-webapp', version: '1.2.0', dependencies: { 'debug': '^4.3.4' } },
          'node_modules/debug': { version: '4.3.4', dependencies: { 'ms': '2.1.2' } },
          'node_modules/ms': { version: '2.1.2' }
        }
      });

      const zipBuf = await createZipBuffer([
        { name: 'webapp-inner/package.json', content: pkgJson },
        { name: 'webapp-inner/package-lock.json', content: lockJson },
        { name: 'webapp-inner/src/index.js', content: 'console.log("hello");' }
      ]);

      const uploadRes = await request(app)
        .post('/api/projects/upload')
        .set('Cookie', [userCookie])
        .attach('file', zipBuf, 'nested-webapp.zip');
      expect(uploadRes.status).toBe(201);
      const projectId = uploadRes.body.project._id;

      const analyzeRes = await request(app)
        .post(`/api/projects/${projectId}/analyze`)
        .set('Cookie', [userCookie]);
      expect(analyzeRes.status).toBe(200);
      expect(analyzeRes.body.project.analysisStatus).toBe('VALID');
      expect(analyzeRes.body.project.projectName).toBe('nested-webapp');
      expect(analyzeRes.body.depAnalysis.totalDependencies).toBeGreaterThanOrEqual(1);
    });
  });
});
