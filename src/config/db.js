const mongoose = require('mongoose');
const seedData = require('./seedData');

let dbStatus = {
  connected: false,
  isMemoryFallback: false,
  type: 'unconnected',
  message: 'Connecting...'
};

const connectDB = async () => {
  const uri = process.env.MONGODB_URI;
  let connected = false;

  if (uri) {
    try {
      await mongoose.connect(uri, {
        useNewUrlParser: true,
        useUnifiedTopology: true,
        serverSelectionTimeoutMS: 4000
      });
      console.log('MongoDB connected successfully');
      connected = true;
      dbStatus = {
        connected: true,
        isMemoryFallback: false,
        type: 'atlas-live',
        message: 'Connected to live MongoDB cluster'
      };
      await seedData();
    } catch (err) {
      console.error('MongoDB connection error:', err.message);
      console.warn('Attempting MongoMemoryServer fallback for local execution...');
    }
  }

  if (!connected) {
    try {
      const { MongoMemoryServer } = require('mongodb-memory-server');
      mongoMemoryServerInstance = await MongoMemoryServer.create();
      const memUri = mongoMemoryServerInstance.getUri();
      await mongoose.connect(memUri, {
        useNewUrlParser: true,
        useUnifiedTopology: true
      });
      console.log('Local MongoDB Memory Server connected successfully at', memUri);
      dbStatus = {
        connected: true,
        isMemoryFallback: true,
        type: 'memory-fallback',
        message: 'Running in Local Demo/Fallback Mode (MongoMemoryServer)'
      };
      await seedData();
    } catch (fallbackErr) {
      console.error('MongoMemoryServer fallback failed:', fallbackErr.message);
      dbStatus = {
        connected: false,
        isMemoryFallback: false,
        type: 'error',
        message: fallbackErr.message
      };
    }
  }
};

connectDB.getDbStatus = () => dbStatus;

module.exports = connectDB;


