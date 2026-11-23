// Minimal in-memory stand-in for the subset of the Mongoose model API used by the services.
// Lets the full database-mode pipeline run in environments without a MongoDB binary.
let seq = 0
const oid = () => (++seq).toString(16).padStart(24, '0')
const clone = o => JSON.parse(JSON.stringify(o))
function matches(doc, q = {}) {
  return Object.entries(q).every(([k, v]) => {
    const dv = doc[k]
    if (v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Date) && !v._bsontype) return true
    return String(dv) === String(v)
  })
}
function fakeModel(name) {
  const rows = []
  const wrap = (row) => {
    if (!row) return null
    const d = { ...row }
    Object.defineProperty(d, 'save', { enumerable: false, value: async function () { const i = rows.findIndex(r => r._id === this._id); const plain = { ...this }; if (i >= 0) rows[i] = plain; else rows.push(plain); return this } })
    Object.defineProperty(d, 'toObject', { enumerable: false, value: function () { return { ...this } } })
    return d
  }
  const query = (list) => {
    const q = { sort() { return q }, lean: async () => clone(list), then: (res, rej) => Promise.resolve(list.map(wrap)).then(res, rej) }
    return q
  }
  const single = (row) => ({ lean: async () => (row ? clone(row) : null), sort() { return this }, then: (res, rej) => Promise.resolve(wrap(row)).then(res, rej) })
  return {
    modelName: name, rows,
    find: (q) => query(rows.filter(r => matches(r, q))),
    findOne: (q) => single(rows.find(r => matches(r, q))),
    countDocuments: async (q) => rows.filter(r => matches(r, q)).length,
    findById: (id) => single(rows.find(r => String(r._id) === String(id))),
    create: async (doc) => { const r = { _id: oid(), ...clone(doc) }; rows.push(r); return wrap(r) },
    insertMany: async (docs) => docs.map(d => { const r = { _id: oid(), ...clone(d) }; rows.push(r); return wrap(r) }),
    deleteMany: async (q) => { let n = 0; for (let i = rows.length - 1; i >= 0; i--) if (matches(rows[i], q)) { rows.splice(i, 1); n++ } return { deletedCount: n } },
    updateOne: async (q, upd) => { const r = rows.find(x => matches(x, q)); if (r && upd.$set) Object.assign(r, clone(upd.$set)); return { modifiedCount: r ? 1 : 0 } },
    aggregate: async () => []
  }
}
module.exports = { fakeModel }
