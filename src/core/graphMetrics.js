'use strict'
/**
 * SDSCC v2 — linear-time structural metrics on the component graph.
 *
 * Real npm graphs contain cycles (e.g. es5-ext <-> es6-iterator) and an exponential number
 * of root-to-node paths, so enumerating paths (the v1 approach) neither terminates on cyclic
 * graphs nor scales on acyclic ones. Here every metric is computed in O(|V| + |E|) on the
 * condensation DAG of strongly connected components (Tarjan, 1972):
 *   depth(v)        shortest number of hops from the application root (BFS),
 *   paths(v)        number of distinct root-to-v paths in the condensation (dynamic programming),
 *   introducers(v)  set of direct dependencies through which v is reachable (bitset propagation),
 *   examplePaths(v) up to K shortest paths for explanation (bounded enumeration).
 */
const { ROOT_KEY } = require('./lockfileGraph')

function buildAdjacency(graph, { includeTypes = null } = {}) {
  const ids = [ROOT_KEY, ...graph.nodes.keys()]
  const index = new Map(ids.map((k, i) => [k, i]))
  const out = ids.map(() => [])
  const inn = ids.map(() => [])
  for (const e of graph.edges) {
    if (includeTypes && !includeTypes.has(e.type)) continue
    const a = index.get(e.from); const b = index.get(e.to)
    if (a === undefined || b === undefined) continue
    out[a].push(b); inn[b].push(a)
  }
  // de-duplicate parallel edges of different types: structural metrics are type-agnostic
  for (let i = 0; i < out.length; i++) {
    out[i] = [...new Set(out[i])]
    inn[i] = [...new Set(inn[i])]
  }
  return { ids, index, out, inn }
}

/** Iterative Tarjan SCC; returns comp[] (component id per vertex) in reverse topological order. */
function tarjanSCC(n, out) {
  let index = 0
  const idx = new Int32Array(n).fill(-1)
  const low = new Int32Array(n)
  const onStack = new Uint8Array(n)
  const stack = []
  const comp = new Int32Array(n).fill(-1)
  let compCount = 0
  const iterPos = new Int32Array(n)
  for (let s = 0; s < n; s++) {
    if (idx[s] !== -1) continue
    const call = [s]
    idx[s] = low[s] = index++
    stack.push(s); onStack[s] = 1
    while (call.length) {
      const v = call[call.length - 1]
      if (iterPos[v] < out[v].length) {
        const w = out[v][iterPos[v]++]
        if (idx[w] === -1) {
          idx[w] = low[w] = index++
          stack.push(w); onStack[w] = 1
          call.push(w)
        } else if (onStack[w]) {
          if (idx[w] < low[v]) low[v] = idx[w]
        }
      } else {
        call.pop()
        if (call.length) {
          const p = call[call.length - 1]
          if (low[v] < low[p]) low[p] = low[v]
        }
        if (low[v] === idx[v]) {
          let w
          do { w = stack.pop(); onStack[w] = 0; comp[w] = compCount } while (w !== v)
          compCount++
        }
      }
    }
  }
  return { comp, compCount }
}

/**
 * Compute all metrics.
 * @param {object} graph result of buildGraph
 * @param {{maxExamplePaths?:number}} opts
 */
function computeMetrics(graph, opts = {}) {
  const K = opts.maxExamplePaths || 3
  const { ids, index, out, inn } = buildAdjacency(graph)
  const n = ids.length
  const r = index.get(ROOT_KEY)

  // --- SCCs and condensation DAG
  const { comp, compCount } = tarjanSCC(n, out)
  const compSize = new Int32Array(compCount)
  for (let v = 0; v < n; v++) compSize[comp[v]]++
  const cOut = Array.from({ length: compCount }, () => new Set())
  for (let v = 0; v < n; v++) for (const w of out[v]) if (comp[v] !== comp[w]) cOut[comp[v]].add(comp[w])
  // Tarjan emits SCCs in reverse topological order -> topological order is descending comp id
  const topo = []
  for (let c = compCount - 1; c >= 0; c--) topo.push(c)

  // --- BFS depth from root
  const depth = new Int32Array(n).fill(-1)
  depth[r] = 0
  const q = [r]
  for (let h = 0; h < q.length; h++) {
    const v = q[h]
    for (const w of out[v]) if (depth[w] === -1) { depth[w] = depth[v] + 1; q.push(w) }
  }

  // --- path counting on the condensation (BigInt: counts exceed 2^53 on real graphs)
  const cPaths = new Array(compCount).fill(0n)
  cPaths[comp[r]] = 1n
  for (const c of topo) {
    if (cPaths[c] === 0n) continue
    for (const d of cOut[c]) cPaths[d] += cPaths[c]
  }

  // --- introducers: which direct dependencies reach each node (bitset over direct deps)
  const directIdx = []
  for (const w of out[r]) directIdx.push(w)
  const bitOf = new Map(directIdx.map((v, i) => [v, 1n << BigInt(i)]))
  const cIntro = new Array(compCount).fill(0n)
  for (const [v, bit] of bitOf) cIntro[comp[v]] |= bit
  for (const c of topo) {
    if (c === comp[r] || cIntro[c] === 0n) continue
    for (const d of cOut[c]) if (d !== comp[r]) cIntro[d] |= cIntro[c]
  }

  // --- bounded example paths over the BFS shortest-path DAG
  const examplePaths = (v) => {
    if (depth[v] < 0) return []
    const res = []
    const walk = (u, suffix) => {
      if (res.length >= K) return
      if (u === r) { res.push([ROOT_KEY, ...suffix]); return }
      for (const p of inn[u]) {
        if (depth[p] === depth[u] - 1) walk(p, [ids[u], ...suffix])
        if (res.length >= K) return
      }
    }
    walk(v, [])
    return res
  }

  const perNode = new Map()
  let cyclicNodes = 0
  let maxDepth = 0
  for (let v = 0; v < n; v++) {
    if (v === r) continue
    const key = ids[v]
    const c = comp[v]
    const p = cPaths[c]
    const bits = cIntro[c]
    const introducers = []
    if (bits !== 0n) {
      for (let i = 0; i < directIdx.length; i++) if ((bits >> BigInt(i)) & 1n) introducers.push(ids[directIdx[i]])
    }
    if (compSize[c] > 1) cyclicNodes++
    if (depth[v] > maxDepth) maxDepth = depth[v]
    perNode.set(key, {
      depth: depth[v] < 0 ? null : depth[v],
      reachable: depth[v] >= 0,
      pathCount: p, // BigInt
      log10Paths: p > 0n ? log10BigInt(p) : null,
      inDegree: inn[v].length,
      outDegree: out[v].length,
      inCycle: compSize[c] > 1,
      introducers,
      examplePaths: examplePaths(v)
    })
  }
  return {
    perNode,
    summary: {
      nodes: n - 1, edges: graph.edges.length, sccCount: compCount, cyclicNodes,
      maxDepth, unreachable: [...perNode.values()].filter(m => !m.reachable).length,
      totalRootPathsLog10: null
    }
  }
}

function log10BigInt(b) {
  const s = b.toString()
  if (s.length <= 15) return Math.log10(Number(b))
  return Math.log10(Number(s.slice(0, 15))) + (s.length - 15)
}

/**
 * Scope by reachability (independent of lockfile flags): a component is "prod" when some
 * path from the root avoids dev edges, "dev" when it is only reachable through a dev edge.
 */
function reachabilityScope(graph) {
  const { ids, index, out } = buildAdjacency(graph, { includeTypes: new Set(['prod', 'optional', 'peer', 'peerOptional', 'workspace']) })
  const r = index.get(ROOT_KEY)
  const seen = new Uint8Array(ids.length)
  seen[r] = 1
  const q = [r]
  for (let h = 0; h < q.length; h++) for (const w of out[q[h]]) if (!seen[w]) { seen[w] = 1; q.push(w) }
  const res = new Map()
  for (let v = 0; v < ids.length; v++) if (v !== r) res.set(ids[v], seen[v] ? 'prod' : 'dev')
  return res
}

module.exports = { computeMetrics, tarjanSCC, buildAdjacency, reachabilityScope, log10BigInt }
