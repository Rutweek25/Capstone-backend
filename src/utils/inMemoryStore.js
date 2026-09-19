const store = {
  projects: new Map(),
  dependencies: new Map(),
  vulnerabilities: new Map(),
  licenses: new Map(),
  risks: new Map(),
  sboms: new Map(),
  policies: new Map(),
  recommendations: new Map(),
  reports: new Map()
};

module.exports = store;
