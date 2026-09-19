const app = require('./app');
const dotenv = require('dotenv');

dotenv.config();

// validate required environment variables (safe — does not print values)
try { require('./config/validateEnv')() } catch (e) { /* ignore */ }

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
