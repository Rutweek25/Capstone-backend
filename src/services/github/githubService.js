const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const axios = require('axios');
const { extractZipSecure } = require('../../utils/zipUtils');

const MAX_REPO_METADATA_SIZE_KB = 200 * 1024; // 200 MB metadata limit
const MAX_STREAMED_ARCHIVE_SIZE_BYTES = 200 * 1024 * 1024; // 200 MB streamed archive limit
const GITHUB_API_TIMEOUT_MS = 25000;
const GITHUB_DOWNLOAD_TIMEOUT_MS = 45000;

function getGithubHeaders() {
  const headers = {
    'User-Agent': 'SDSCC-Security-Compliance-Scanner/1.0',
    'Accept': 'application/vnd.github.v3+json'
  };
  if (process.env.GITHUB_TOKEN) {
    headers['Authorization'] = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  return headers;
}

/**
 * Maps axios error to clean human-readable error without exposing stack traces.
 */
function handleGithubApiError(err, context = 'repository') {
  if (err.response) {
    const status = err.response.status;
    const remaining = err.response.headers?.['x-ratelimit-remaining'];

    if ((status === 403 || status === 429) && remaining === '0') {
      const resetTime = err.response.headers?.['x-ratelimit-reset'];
      const resetMsg = resetTime ? ` (resets at ${new Date(resetTime * 1000).toLocaleTimeString()})` : '';
      const error = new Error(`GitHub API rate limit exceeded. Please try again later${resetMsg}.`);
      error.status = 429;
      return error;
    }

    if (status === 404) {
      const error = new Error(`GitHub ${context} not found or is private. Only public repositories are supported.`);
      error.status = 404;
      return error;
    }

    if (status === 401) {
      const error = new Error('GitHub API authentication failed.');
      error.status = 401;
      return error;
    }

    const message = err.response.data?.message || `GitHub returned error status ${status}`;
    const error = new Error(`GitHub error: ${message}`);
    error.status = status;
    return error;
  }

  if (err.code === 'ECONNABORTED' || err.message.includes('timeout')) {
    const error = new Error('Connection to GitHub timed out. Please verify your network and try again.');
    error.status = 504;
    return error;
  }

  const error = new Error('GitHub could not be reached. Please check network connectivity and try again.');
  error.status = 502;
  return error;
}

/**
 * Fetches repository metadata from GitHub REST API.
 * Enforces:
 * - Public repositories only
 * - Metadata size limits (< 200MB)
 * - Rate-limit compliance (never aggressively retries)
 *
 * @param {string} owner - Repository owner login
 * @param {string} repo - Repository name
 * @returns {Promise<{ owner: string, repo: string, defaultBranch: string, sizeKb: number, isPrivate: boolean }>}
 */
async function fetchRepositoryInfo(owner, repo) {
  const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

  try {
    const response = await axios.get(url, {
      headers: getGithubHeaders(),
      timeout: GITHUB_API_TIMEOUT_MS,
      maxRedirects: 3
    });

    const data = response.data;

    if (data.private) {
      const err = new Error('Private repositories are not supported in Version 1. Only public repositories can be analyzed.');
      err.status = 403;
      throw err;
    }

    if (data.size && data.size > MAX_REPO_METADATA_SIZE_KB) {
      const sizeMb = Math.round(data.size / 1024);
      const err = new Error(`This repository (${sizeMb} MB) exceeds the supported analysis limit of 200 MB.`);
      err.status = 413;
      throw err;
    }

    return {
      owner: data.owner?.login || owner,
      repo: data.name || repo,
      defaultBranch: data.default_branch || 'main',
      sizeKb: data.size || 0,
      isPrivate: false
    };
  } catch (err) {
    if (err.status) throw err;
    throw handleGithubApiError(err, 'repository');
  }
}

/**
 * Resolves the exact immutable 40-character commit SHA for a branch.
 *
 * @param {string} owner - Repository owner
 * @param {string} repo - Repository name
 * @param {string} branch - Branch name
 * @returns {Promise<string>} - 40-character commit SHA
 */
async function resolveCommitSha(owner, repo, branch) {
  const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(branch)}`;

  try {
    const response = await axios.get(url, {
      headers: getGithubHeaders(),
      timeout: GITHUB_API_TIMEOUT_MS,
      maxRedirects: 3
    });

    const sha = response.data?.sha;
    if (!sha || typeof sha !== 'string' || sha.length < 7) {
      const err = new Error(`Could not resolve commit SHA for branch '${branch}'.`);
      err.status = 404;
      throw err;
    }

    return sha;
  } catch (err) {
    if (err.status) throw err;
    throw handleGithubApiError(err, `branch '${branch}'`);
  }
}

/**
 * Returns a secure isolated temporary directory outside any static/public path.
 */
function getSecureTempBase() {
  // Use D:\ if available for disk space, otherwise backend/temp
  if (fs.existsSync('D:\\')) {
    const dBase = 'D:\\sdscc-temp\\github-workspaces';
    if (!fs.existsSync(dBase)) fs.mkdirSync(dBase, { recursive: true });
    return dBase;
  }
  const defaultBase = path.join(__dirname, '../../../temp/github-workspaces');
  if (!fs.existsSync(defaultBase)) fs.mkdirSync(defaultBase, { recursive: true });
  return defaultBase;
}

/**
 * Downloads a GitHub repository source archive for a specific commit SHA,
 * strictly enforces streamed byte limit (<200MB), extracts via extractZipSecure,
 * and cleans up the downloaded zip archive.
 *
 * @param {string} owner - Repository owner
 * @param {string} repo - Repository name
 * @param {string} commitSha - Exact 40-char commit SHA
 * @returns {Promise<{ workspaceDir: string, archivePath: string }>}
 */
async function downloadAndExtractRepository(owner, repo, commitSha) {
  const tempBase = getSecureTempBase();
  const uniqueId = `${owner}-${repo}-${commitSha.slice(0, 7)}-${crypto.randomBytes(6).toString('hex')}`;
  const archivePath = path.join(tempBase, `${uniqueId}.zip`);
  const workspaceDir = path.join(tempBase, uniqueId);

  await fs.promises.mkdir(workspaceDir, { recursive: true });

  // Use GitHub zipball API with automatic redirect following
  const downloadUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/zipball/${commitSha}`;

  try {
    const response = await axios({
      method: 'GET',
      url: downloadUrl,
      headers: getGithubHeaders(),
      responseType: 'stream',
      timeout: GITHUB_DOWNLOAD_TIMEOUT_MS,
      maxRedirects: 5
    });

    let downloadedBytes = 0;
    const writeStream = fs.createWriteStream(archivePath);

    await new Promise((resolve, reject) => {
      response.data.on('data', (chunk) => {
        downloadedBytes += chunk.length;
        if (downloadedBytes > MAX_STREAMED_ARCHIVE_SIZE_BYTES) {
          response.data.destroy();
          writeStream.destroy();
          const limitErr = new Error('Repository archive exceeds maximum supported download limit of 200 MB.');
          limitErr.status = 413;
          reject(limitErr);
        }
      });

      response.data.on('error', (err) => {
        writeStream.destroy();
        reject(err);
      });

      writeStream.on('error', (err) => {
        reject(err);
      });

      writeStream.on('finish', resolve);
      response.data.pipe(writeStream);
    });

    // Securely extract the zip archive (anti-traversal, anti-zipbomb)
    await extractZipSecure(archivePath, workspaceDir, {
      maxTotalSize: MAX_STREAMED_ARCHIVE_SIZE_BYTES,
      maxEntries: 10000
    });

    // Remove the zip archive immediately to conserve disk
    try {
      await fs.promises.unlink(archivePath);
    } catch (e) {}

    return { workspaceDir, archivePath };
  } catch (err) {
    // Clean up on failure
    try {
      if (fs.existsSync(archivePath)) await fs.promises.unlink(archivePath);
    } catch (e) {}
    try {
      if (fs.existsSync(workspaceDir)) await fs.promises.rm(workspaceDir, { recursive: true, force: true });
    } catch (e) {}

    if (err.status) throw err;
    throw handleGithubApiError(err, 'archive download');
  }
}

/**
 * Clean up temporary workspace directory.
 * Must always be called in a finally block.
 *
 * @param {string} workspaceDir - Directory to remove
 */
async function cleanupWorkspace(workspaceDir) {
  if (!workspaceDir || typeof workspaceDir !== 'string') return;
  try {
    if (fs.existsSync(workspaceDir)) {
      await fs.promises.rm(workspaceDir, { recursive: true, force: true });
    }
  } catch (err) {
    console.warn('Workspace cleanup warning:', err.message);
  }
}

module.exports = {
  fetchRepositoryInfo,
  resolveCommitSha,
  downloadAndExtractRepository,
  cleanupWorkspace,
  MAX_STREAMED_ARCHIVE_SIZE_BYTES,
  MAX_REPO_METADATA_SIZE_KB
};
