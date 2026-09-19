// Simple environment validation — logs missing required variables without printing values.
const required = [ 'MONGODB_URI' ]

function validate() {
  for (const v of required) {
    if (!process.env[v] || process.env[v].trim() === '') {
      // Do not print the value — only notify that it is missing.
      console.warn(`Missing required environment variable: ${v}`)
    }
  }
}

module.exports = validate
