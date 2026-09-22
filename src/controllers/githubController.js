const mongoose = require('mongoose');
const Project = require('../models/Project');
const { validateAndNormalizeGithubUrl, validateBranchName } = require('../services/github/githubValidator');
const githubService = require('../services/github/githubService');
const { runCommonAnalysisPipeline } = require('../services/pipelineService');
const inMemoryStore = require('../utils/inMemoryStore');

/**
 * POST /api/projects/github/validate
 * Pre-flight validation of a GitHub repository URL and branch.
 */
exports.validateGithubRepo = async (req, res, next) => {
  try {
    const { repositoryUrl, branch } = req.body;

    const urlCheck = validateAndNormalizeGithubUrl(repositoryUrl);
    if (!urlCheck.isValid) {
      return res.status(400).json({ valid: false, error: urlCheck.error });
    }

    const branchCheck = validateBranchName(branch);
    if (!branchCheck.isValid) {
      return res.status(400).json({ valid: false, error: branchCheck.error });
    }

    const repoInfo = await githubService.fetchRepositoryInfo(urlCheck.owner, urlCheck.repo);
    const targetBranch = branchCheck.branch || repoInfo.defaultBranch;
    const commitSha = await githubService.resolveCommitSha(urlCheck.owner, urlCheck.repo, targetBranch);

    return res.json({
      valid: true,
      repositoryUrl: urlCheck.normalizedUrl,
      owner: urlCheck.owner,
      repo: urlCheck.repo,
      defaultBranch: repoInfo.defaultBranch,
      targetBranch,
      commitSha,
      sizeKb: repoInfo.sizeKb
    });
  } catch (err) {
    return res.status(err.status || 400).json({
      valid: false,
      error: err.message
    });
  }
};

/**
 * POST /api/projects/from-github
 * Ingests a public GitHub repository, resolves exact commit SHA,
 * unpacks into an isolated workspace, and runs the common SDSCC security analysis pipeline.
 */
exports.createProjectFromGithub = async (req, res, next) => {
  let workspaceDir = null;
  try {
    const { repositoryUrl, branch, forceReanalyze } = req.body;

    // 1. Authenticate user & enforce server-side ownership
    const ownerId = req.user ? req.user._id : null;
    if (!ownerId && process.env.NODE_ENV === 'production') {
      return res.status(401).json({ message: 'Authentication required to analyze GitHub repositories.' });
    }

    // 2. Validate URL format
    const urlCheck = validateAndNormalizeGithubUrl(repositoryUrl);
    if (!urlCheck.isValid) {
      return res.status(400).json({ message: urlCheck.error });
    }

    // 3. Validate optional branch
    const branchCheck = validateBranchName(branch);
    if (!branchCheck.isValid) {
      return res.status(400).json({ message: branchCheck.error });
    }

    // 4. Resolve repository metadata and default branch
    const repoInfo = await githubService.fetchRepositoryInfo(urlCheck.owner, urlCheck.repo);
    const targetBranch = branchCheck.branch || repoInfo.defaultBranch;

    // 5. Resolve exact immutable commit SHA
    const commitSha = await githubService.resolveCommitSha(urlCheck.owner, urlCheck.repo, targetBranch);

    // 6. Duplicate Repository Analysis Check (same user + repo + commit)
    if (mongoose.connection.readyState === 1 && ownerId) {
      const existingProject = await Project.findOne({
        ownerId,
        'github.repositoryUrl': urlCheck.normalizedUrl,
        'github.commitSha': commitSha
      });

      if (existingProject && forceReanalyze !== true) {
        return res.status(200).json({
          duplicate: true,
          message: 'This repository commit has already been analyzed.',
          existingProjectId: existingProject._id,
          project: existingProject
        });
      }
    }

    // 7. Instantiate Project in database
    let project;
    const projectAttributes = {
      name: `${urlCheck.owner}/${urlCheck.repo}`,
      projectName: urlCheck.repo,
      ecosystem: 'npm',
      ownerId, // Strictly assigned from authenticated user context, ignores client input
      sourceType: 'github',
      status: 'scanning',
      analysisStatus: 'SCANNING',
      github: {
        repositoryUrl: urlCheck.normalizedUrl,
        owner: urlCheck.owner,
        name: urlCheck.repo,
        branch: targetBranch,
        commitSha,
        defaultBranch: repoInfo.defaultBranch,
        fetchedAt: new Date()
      }
    };

    if (mongoose.connection.readyState === 1) {
      project = await Project.create(projectAttributes);
    } else {
      project = {
        _id: `live-gh-${Date.now()}`,
        ...projectAttributes,
        createdAt: new Date(),
        save: async () => {}
      };
      inMemoryStore.projects.set(project._id, project);
    }

    // 8. Download and unpack repository source into secure isolated workspace
    const downloaded = await githubService.downloadAndExtractRepository(urlCheck.owner, urlCheck.repo, commitSha);
    workspaceDir = downloaded.workspaceDir;

    // 9. Execute the Common SDSCC Analysis Pipeline (Static analysis only — NO code execution)
    const pipelineResult = await runCommonAnalysisPipeline(project, workspaceDir);

    return res.status(201).json({
      success: true,
      project: pipelineResult.project,
      scanResult: pipelineResult.scanResult,
      depAnalysis: pipelineResult.depAnalysis
    });
  } catch (err) {
    console.error('GitHub project analysis error:', err.message);
    return res.status(err.status || 500).json({
      message: err.message || 'GitHub repository analysis failed.',
      detail: err.message
    });
  } finally {
    // 10. Workspace cleanup — ALWAYS executed in finally block
    if (workspaceDir) {
      await githubService.cleanupWorkspace(workspaceDir);
    }
  }
};
