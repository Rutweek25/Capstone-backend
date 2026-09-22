const mongoose = require('mongoose');

const UserSchema = new mongoose.Schema({
  googleId: { 
    type: String, 
    unique: true, 
    sparse: true,
    index: true 
  },
  name: { 
    type: String, 
    required: true,
    trim: true 
  },
  email: { 
    type: String, 
    required: true, 
    lowercase: true, 
    trim: true,
    index: true 
  },
  profileImage: { 
    type: String,
    default: '' 
  },
  authProvider: { 
    type: String, 
    default: 'google',
    enum: ['google', 'system', 'local']
  },
  role: { 
    type: String, 
    default: 'user',
    enum: ['user', 'admin']
  },
  lastLoginAt: { 
    type: Date, 
    default: Date.now 
  },
  createdAt: { 
    type: Date, 
    default: Date.now 
  },
  updatedAt: { 
    type: Date, 
    default: Date.now 
  }
});

UserSchema.pre('save', function(next) {
  this.updatedAt = new Date();
  next();
});

module.exports = mongoose.model('User', UserSchema);
