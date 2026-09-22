/**
 * GitHub URL and Reference Validation Module
 * Enforces strict validation of GitHub public repository targets.
 */

const GITHUB_URL_REGEX = /^https:\/\/github\.com\/([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+?)(\.git)?\/?$/;
const DANGEROUS_CHARS_REGEX = /[;&|`$<>\\]/;
const GIT_REF_DISALLOWED_REGEX = /[\x00-\x1f\x7f ~^:?*\[\\]|\.\.|\/\.|\/\/|\.$|^\/|^\./;

/**
 * Validates and normalizes a GitHub repository URL.
 * Only accepts standard HTTPS GitHub repository URLs.
 * Rejects IP addresses, localhost, file protocols, query params, and non-GitHub hosts.
 *
 * @param {string} rawUrl - The input URL string
 * @returns {{ isValid: boolean, normalizedUrl: string, owner: string, repo: string, error?: string }}
 */
function validateAndNormalizeGithubUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { isValid: false, error: 'Repository URL is required.' };
  }

  const trimmed = rawUrl.trim();

  // Reject local/network addresses and unsupported protocols
  if (
    trimmed.includes('localhost') ||
    trimmed.includes('127.0.0.1') ||
    trimmed.includes('0.0.0.0') ||
    trimmed.startsWith('file:') ||
    trimmed.startsWith('ftp:') ||
    trimmed.startsWith('http://') ||
    trimmed.startsWith('git@')
  ) {
    return { isValid: false, error: 'Only public HTTPS GitHub repository URLs are supported (e.g. https://github.com/owner/repo).' };
  }

  // Reject URLs with query parameters or fragments
  if (trimmed.includes('?') || trimmed.includes('#')) {
    return { isValid: false, error: 'Repository URL must not contain query parameters or fragments.' };
  }

  const match = trimmed.match(GITHUB_URL_REGEX);
  if (!match) {
    return { 
      isValid: false, 
      error: 'Invalid GitHub repository URL. Must be in the format https://github.com/owner/repository' 
    };
  }

  let owner = match[1].trim();
  let repo = match[2].trim();

  // Disallow dot-dot path traversal names
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..') {
    return { isValid: false, error: 'Invalid repository owner or name path.' };
  }

  // Remove .git suffix if present
  if (repo.endsWith('.git')) {
    repo = repo.slice(0, -4);
  }

  const normalizedUrl = `https://github.com/${owner}/${repo}`;

  return {
    isValid: true,
    normalizedUrl,
    owner,
    repo
  };
}

/**
 * Validates a git branch reference name.
 *
 * @param {string} [branch] - Optional branch name
 * @returns {{ isValid: boolean, branch: string|null, error?: string }}
 */
function validateBranchName(branch) {
  if (!branch || typeof branch !== 'string' || !branch.trim()) {
    return { isValid: true, branch: null };
  }

  const trimmed = branch.trim();

  if (trimmed.length > 200) {
    return { isValid: false, error: 'Branch name is too long (maximum 200 characters).' };
  }

  if (DANGEROUS_CHARS_REGEX.test(trimmed) || GIT_REF_DISALLOWED_REGEX.test(trimmed)) {
    return { isValid: false, error: 'Branch name contains invalid or unsafe characters.' };
  }

  return {
    isValid: true,
    branch: trimmed
  };
}

module.exports = {
  validateAndNormalizeGithubUrl,
  validateBranchName
};
