process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'test-secret-key-for-sdscc-unit-tests-2026';
process.env.DEMO_MODE = 'true';

const fs = require('fs');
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

describe('SDSCC Authentication, Session, Ownership & Authorization Test Suite', () => {
  let mongoServer;
  let userA, userB;
  let sessionCookieA, sessionCookieB;
  let projectA, projectB;

  jest.setTimeout(60000);

  beforeAll(async () => {
    mongoServer = await MongoMemoryServer.create();
    await mongoose.connect(mongoServer.getUri('sdscc_auth_test'), {
      useNewUrlParser: true,
      useUnifiedTopology: true
    });

    // Seed test users
    userA = await User.create({
      googleId: 'google-sub-alpha-123',
      name: 'Alice Security Lead',
      email: 'alice@enterprise.com',
      profileImage: 'https://example.com/alice.jpg',
      authProvider: 'google',
      role: 'user'
    });

    userB = await User.create({
      googleId: 'google-sub-beta-456',
      name: 'Bob DevSecOps',
      email: 'bob@enterprise.com',
      profileImage: 'https://example.com/bob.jpg',
      authProvider: 'google',
      role: 'user'
    });

    // Helper to issue server session and cookie for test users
    const jwt = require('jsonwebtoken');
    const crypto = require('crypto');

    const makeSession = async (user) => {
      const sessionId = crypto.randomBytes(32).toString('hex');
      await Session.create({
        sessionId,
        userId: user._id,
        expiresAt: new Date(Date.now() + 7 * 24 * 3600 * 1000),
        revoked: false
      });
      const token = jwt.sign(
        { sessionId, userId: user._id },
        process.env.SESSION_SECRET,
        { expiresIn: '7d' }
      );
      return `sdscc_session=${token}`;
    };

    sessionCookieA = await makeSession(userA);
    sessionCookieB = await makeSession(userB);

    // Create user-owned projects
    projectA = await Project.create({
      name: 'alpha-security-service',
      projectName: 'Alpha Security Service',
      projectVersion: '1.0.0',
      ecosystem: 'npm',
      ownerId: userA._id,
      status: 'completed',
      analysisStatus: 'VALID',
      dependencyAnalysisStatus: 'COMPLETED'
    });

    projectB = await Project.create({
      name: 'beta-payment-engine',
      projectName: 'Beta Payment Engine',
      projectVersion: '2.0.0',
      ecosystem: 'npm',
      ownerId: userB._id,
      status: 'completed',
      analysisStatus: 'VALID',
      dependencyAnalysisStatus: 'COMPLETED'
    });
  });

  afterAll(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
    await mongoServer.stop();
  });

  describe('1. Session Authentication & Revocation (/api/auth)', () => {
    it('returns 401 when unauthenticated user calls protected endpoint', async () => {
      const res = await request(app).get('/api/projects');
      expect(res.status).toBe(401);
      expect(res.body.authenticated).toBe(false);
    });

    it('returns authenticated user information via /api/auth/me with valid session cookie', async () => {
      const res = await request(app)
        .get('/api/auth/me')
        .set('Cookie', [sessionCookieA]);

      expect(res.status).toBe(200);
      expect(res.body.authenticated).toBe(true);
      expect(res.body.user.email).toBe('alice@enterprise.com');
      expect(res.body.user.name).toBe('Alice Security Lead');
    });

    it('successfully revokes session in database upon /api/auth/logout', async () => {
      // Create a dedicated session for logout test
      const jwt = require('jsonwebtoken');
      const crypto = require('crypto');
      const logoutSessionId = crypto.randomBytes(32).toString('hex');
      await Session.create({
        sessionId: logoutSessionId,
        userId: userA._id,
        expiresAt: new Date(Date.now() + 3600 * 1000),
        revoked: false
      });
      const logoutToken = jwt.sign(
        { sessionId: logoutSessionId, userId: userA._id },
        process.env.SESSION_SECRET,
        { expiresIn: '1h' }
      );
      const cookie = `sdscc_session=${logoutToken}`;

      // Verify active
      const beforeRes = await request(app).get('/api/auth/me').set('Cookie', [cookie]);
      expect(beforeRes.body.authenticated).toBe(true);

      // Perform logout
      const logoutRes = await request(app).post('/api/auth/logout').set('Cookie', [cookie]);
      expect(logoutRes.status).toBe(200);
      expect(logoutRes.body.authenticated).toBe(false);

      // Verify database record has revoked: true
      const sessionInDb = await Session.findOne({ sessionId: logoutSessionId });
      expect(sessionInDb.revoked).toBe(true);

      // Verify subsequent request is rejected because session was revoked
      const afterRes = await request(app).get('/api/projects').set('Cookie', [cookie]);
      expect(afterRes.status).toBe(401);
    });

    it('enforces DEMO_MODE guard on /api/auth/dev-login', async () => {
      // Should succeed when DEMO_MODE=true
      const res = await request(app).post('/api/auth/dev-login');
      expect(res.status).toBe(200);
      expect(res.body.authenticated).toBe(true);
      expect(res.body.user.email).toBe('demo@sdscc.internal');

      // Should be forbidden when DEMO_MODE is false
      process.env.DEMO_MODE = 'false';
      const forbiddenRes = await request(app).post('/api/auth/dev-login');
      expect(forbiddenRes.status).toBe(403);
      process.env.DEMO_MODE = 'true';
    });
  });

  describe('2. Project Ownership & Strict User Isolation', () => {
    it('returns ONLY User A projects when User A queries /api/projects', async () => {
      const res = await request(app)
        .get('/api/projects')
        .set('Cookie', [sessionCookieA]);

      expect(res.status).toBe(200);
      expect(res.body.projects).toBeDefined();
      const ids = res.body.projects.map(p => p._id);
      expect(ids).toContain(projectA._id.toString());
      expect(ids).not.toContain(projectB._id.toString());
    });

    it('returns ONLY User B projects when User B queries /api/projects', async () => {
      const res = await request(app)
        .get('/api/projects')
        .set('Cookie', [sessionCookieB]);

      expect(res.status).toBe(200);
      const ids = res.body.projects.map(p => p._id);
      expect(ids).toContain(projectB._id.toString());
      expect(ids).not.toContain(projectA._id.toString());
    });

    it('allows User A to access User A project details', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectA._id}`)
        .set('Cookie', [sessionCookieA]);

      expect(res.status).toBe(200);
      expect(res.body.project._id).toBe(projectA._id.toString());
    });

    it('PREVENTS CROSS-USER ENUMERATION: User A cannot access User B project (returns 404)', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectB._id}`)
        .set('Cookie', [sessionCookieA]);

      // Returns 404 so existence of another user's project is never leaked
      expect(res.status).toBe(404);
      expect(res.body.message).toBe('Project not found');
    });

    it('PREVENTS CROSS-USER ENUMERATION: User A cannot access User B dependencies', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectB._id}/dependencies`)
        .set('Cookie', [sessionCookieA]);

      expect(res.status).toBe(404);
    });

    it('PREVENTS CROSS-USER ENUMERATION: User A cannot access User B vulnerabilities', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectB._id}/vulnerabilities`)
        .set('Cookie', [sessionCookieA]);

      expect(res.status).toBe(404);
    });

    it('PREVENTS CROSS-USER ENUMERATION: User A cannot access User B SBOM', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectB._id}/sbom`)
        .set('Cookie', [sessionCookieA]);

      expect(res.status).toBe(404);
    });

    it('PREVENTS CROSS-USER ENUMERATION: User A cannot access User B compliance reports', async () => {
      const res = await request(app)
        .get(`/api/projects/${projectB._id}/reports`)
        .set('Cookie', [sessionCookieA]);

      expect(res.status).toBe(404);
    });

    it('uploadProject ignores ownerId provided in request body and assigns authenticated user ID', async () => {
      // Simulate file upload with attempt to spoof ownerId in body
      const res = await request(app)
        .post('/api/projects/upload')
        .set('Cookie', [sessionCookieA])
        .field('ownerId', userB._id.toString()) // Spoof attempt
        .attach('file', Buffer.from('dummy zip content'), 'test-service.zip');

      expect(res.status).toBe(201);
      expect(res.body.project).toBeDefined();
      expect(res.body.project.ownerId.toString()).toBe(userA._id.toString());
      expect(res.body.project.ownerId.toString()).not.toBe(userB._id.toString());
    });
  });

  describe('3. Immutable Google Identity Key (Google sub)', () => {
    it('guarantees Google sub uniqueness and prevents duplicate users', async () => {
      const duplicateSub = 'google-sub-alpha-123';
      let errorThrown = false;
      try {
        await User.create({
          googleId: duplicateSub,
          name: 'Imposter User',
          email: 'imposter@enterprise.com'
        });
      } catch (err) {
        errorThrown = true;
      }
      expect(errorThrown).toBe(true);
    });
  });
});
