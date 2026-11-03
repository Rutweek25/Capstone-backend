const { buildGraph, npmPurl, ROOT_KEY } = require('../../src/core/lockfileGraph')
const { computeMetrics } = require('../../src/core/graphMetrics')

const lockV3 = (packages) => ({ name: 'app', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'app', version: '1.0.0' }, ...packages } })
const edgesOf = g => g.edges.map(e => `${e.from}>${e.to}:${e.type}`).sort()

describe('lockfile graph construction (Node.js resolution)', () => {
  test('hoisted transitive dependency resolves to the root node_modules copy (v1 produced name "node_modules" and @UNKNOWN children)', () => {
    const pkg = { name: 'app', version: '1.0.0', dependencies: { express: '^4.0.0' } }
    const g = buildGraph(lockV3({
      'node_modules/express': { version: '4.18.2', dependencies: { 'body-parser': '1.20.1' } },
      'node_modules/body-parser': { version: '1.20.1' }
    }), pkg)
    expect([...g.nodes.keys()].sort()).toEqual(['body-parser@1.20.1', 'express@4.18.2'])
    expect(edgesOf(g)).toEqual([`${ROOT_KEY}>express@4.18.2:prod`, 'express@4.18.2>body-parser@1.20.1:prod'])
    expect(g.nodes.get('express@4.18.2').isDirect).toBe(true)
    expect(g.nodes.get('body-parser@1.20.1').isDirect).toBe(false)
  })

  test('nested copy shadows the hoisted one for its parent only', () => {
    const pkg = { name: 'app', version: '1.0.0', dependencies: { a: '^1', b: '^1' } }
    const g = buildGraph(lockV3({
      'node_modules/a': { version: '1.0.0', dependencies: { b: '^2' } },
      'node_modules/a/node_modules/b': { version: '2.0.0' },
      'node_modules/b': { version: '1.5.0' }
    }), pkg)
    expect(edgesOf(g)).toEqual([`${ROOT_KEY}>a@1.0.0:prod`, `${ROOT_KEY}>b@1.5.0:prod`, 'a@1.0.0>b@2.0.0:prod'])
  })

  test('scoped packages keep their names and get percent-encoded purls (v1 split on "@" and lost the name)', () => {
    const pkg = { name: 'app', version: '1.0.0', dependencies: { '@babel/core': '^7' } }
    const g = buildGraph(lockV3({ 'node_modules/@babel/core': { version: '7.22.0' } }), pkg)
    const n = g.nodes.get('@babel/core@7.22.0')
    expect(n.name).toBe('@babel/core')
    expect(n.purl).toBe('pkg:npm/%40babel/core@7.22.0')
    expect(npmPurl('left-pad', '1.3.0')).toBe('pkg:npm/left-pad@1.3.0')
  })

  test('npm aliases resolve by folder but are identified by the real package', () => {
    const pkg = { name: 'app', version: '1.0.0', dependencies: { 'string-width-cjs': 'npm:string-width@^4.2.0' } }
    const g = buildGraph(lockV3({ 'node_modules/string-width-cjs': { name: 'string-width', version: '4.2.3' } }), pkg)
    expect(g.nodes.has('string-width@4.2.3')).toBe(true)
    expect(g.edges[0].to).toBe('string-width@4.2.3')
  })

  test('optionalDependencies override dependencies (npm precedence) and dev scope is derived from paths', () => {
    const pkg = { name: 'app', version: '1.0.0', dependencies: { a: '1', b: '1' }, optionalDependencies: { b: '1' }, devDependencies: { t: '1' } }
    const g = buildGraph(lockV3({
      'node_modules/a': { version: '1.0.0', dependencies: { shared: '1' } },
      'node_modules/b': { version: '1.0.0', optional: true },
      'node_modules/t': { version: '1.0.0', dev: true, dependencies: { shared: '1', devonly: '1' } },
      'node_modules/shared': { version: '1.0.0' },
      'node_modules/devonly': { version: '1.0.0', dev: true }
    }), pkg)
    expect(g.edges.find(e => e.to === 'b@1.0.0').type).toBe('optional')
    expect(g.nodes.get('shared@1.0.0').scope).toBe('prod') // reachable from a production path
    expect(g.nodes.get('devonly@1.0.0').scope).toBe('dev')
    expect(g.nodes.get('t@1.0.0').scope).toBe('dev')
    expect(g.nodes.get('b@1.0.0').scope).toBe('optional')
  })

  test('workspaces: link entries are followed and the root owns each workspace', () => {
    const pkg = { name: 'mono', version: '1.0.0', workspaces: ['packages/*'] }
    const lock = lockV3({
      'packages/lib': { name: '@mono/lib', version: '0.1.0', dependencies: { ms: '^2' } },
      'node_modules/@mono/lib': { resolved: 'packages/lib', link: true },
      'node_modules/ms': { version: '2.1.3' }
    })
    lock.packages[''].workspaces = ['packages/*']
    const g = buildGraph(lock, pkg)
    expect(edgesOf(g)).toEqual([`${ROOT_KEY}>@mono/lib@0.1.0:workspace`, '@mono/lib@0.1.0>ms@2.1.3:prod'].sort())
  })

  test('lockfile v1: edges come from "requires" (not from nesting) and optional kinds are inferred like npm', () => {
    const pkg = { name: 'old', version: '1.0.0', dependencies: { a: '^1' } }
    const lock = {
      name: 'old', version: '1.0.0', lockfileVersion: 1, requires: true,
      dependencies: {
        a: { version: '1.0.0', requires: { b: '^1', c: '^1' } },
        b: { version: '1.0.0' },
        c: { version: '1.0.0', optional: true }
      }
    }
    const g = buildGraph(lock, pkg)
    expect(edgesOf(g)).toEqual([`${ROOT_KEY}>a@1.0.0:prod`, 'a@1.0.0>b@1.0.0:prod', 'a@1.0.0>c@1.0.0:optional'])
  })

  test('no lockfile: direct dependencies are reported as unresolved and the gap is recorded', () => {
    const g = buildGraph(null, { name: 'x', version: '1.0.0', dependencies: { lodash: '^4' } })
    expect(g.nodes.get('lodash@').unresolved).toBe(true)
    expect(g.warnings.join(' ')).toMatch(/No lockfile/)
  })
})

describe('linear-time graph metrics', () => {
  test('diamond: depth, path count and introducers', () => {
    const pkg = { name: 'app', version: '1.0.0', dependencies: { a: '1', b: '1' } }
    const g = buildGraph(lockV3({
      'node_modules/a': { version: '1.0.0', dependencies: { c: '1' } },
      'node_modules/b': { version: '1.0.0', dependencies: { c: '1' } },
      'node_modules/c': { version: '1.0.0' }
    }), pkg)
    const m = computeMetrics(g).perNode.get('c@1.0.0')
    expect(m.depth).toBe(2)
    expect(m.pathCount).toBe(2n)
    expect(m.introducers.sort()).toEqual(['a@1.0.0', 'b@1.0.0'])
    expect(m.examplePaths.length).toBe(2)
  })

  test('cycles terminate (v1 BFS without a visited set would loop forever on a correct graph)', () => {
    const pkg = { name: 'app', version: '1.0.0', dependencies: { x: '1' } }
    const g = buildGraph(lockV3({
      'node_modules/x': { version: '1.0.0', dependencies: { y: '1' } },
      'node_modules/y': { version: '1.0.0', dependencies: { x: '1' } }
    }), pkg)
    const r = computeMetrics(g)
    expect(r.perNode.get('y@1.0.0').inCycle).toBe(true)
    expect(r.perNode.get('y@1.0.0').pathCount).toBe(1n)
    expect(r.summary.cyclicNodes).toBe(2)
  })

  test('path counts are exact beyond 2^53 (BigInt)', () => {
    // chain of 60 diamonds -> 2^60 root paths to the sink
    const packages = {}
    const deps = { d0a: '1', d0b: '1' }
    for (let i = 0; i < 60; i++) {
      const next = i < 59 ? { [`d${i + 1}a`]: '1', [`d${i + 1}b`]: '1' } : { sink: '1' }
      packages[`node_modules/d${i}a`] = { version: '1.0.0', dependencies: next }
      packages[`node_modules/d${i}b`] = { version: '1.0.0', dependencies: next }
    }
    packages['node_modules/sink'] = { version: '1.0.0' }
    const g = buildGraph(lockV3(packages), { name: 'app', version: '1.0.0', dependencies: deps })
    expect(computeMetrics(g).perNode.get('sink@1.0.0').pathCount).toBe(2n ** 60n)
  })
})
