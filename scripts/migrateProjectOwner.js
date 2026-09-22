/**
 * Database Migration Script: Assign unowned projects to a target user
 * 
 * Usage:
 *   node scripts/migrateProjectOwner.js <target_user_id_or_email>
 * 
 * Example:
 *   node scripts/migrateProjectOwner.js admin@sdscc.internal
 */

const mongoose = require('mongoose');
const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '../.env') });

const Project = require('../src/models/Project');
const User = require('../src/models/User');

async function migrate() {
  const targetIdentifier = process.argv[2] || process.env.MIGRATION_DEFAULT_OWNER;
  
  if (!targetIdentifier) {
    console.error('ERROR: Please provide a target User ID or Email as an argument.');
    console.error('Usage: node scripts/migrateProjectOwner.js <user_id_or_email>');
    process.exit(1);
  }

  const mongoUri = process.env.MONGODB_URI;
  if (!mongoUri) {
    console.error('ERROR: MONGODB_URI is not set in environment.');
    process.exit(1);
  }

  console.log('Connecting to database...');
  await mongoose.connect(mongoUri, { useNewUrlParser: true, useUnifiedTopology: true });

  let targetUser;
  if (mongoose.Types.ObjectId.isValid(targetIdentifier)) {
    targetUser = await User.findById(targetIdentifier);
  }
  if (!targetUser) {
    targetUser = await User.findOne({ email: targetIdentifier.toLowerCase() });
  }

  if (!targetUser) {
    console.error(`ERROR: Target user "${targetIdentifier}" not found.`);
    process.exit(1);
  }

  console.log(`Target owner resolved: ${targetUser.name} (${targetUser.email}) [${targetUser._id}]`);

  const unownedCount = await Project.countDocuments({
    $or: [
      { ownerId: { $exists: false } },
      { ownerId: null }
    ]
  });

  console.log(`Found ${unownedCount} legacy project(s) without an ownerId.`);

  if (unownedCount === 0) {
    console.log('No migration needed. All projects already have an ownerId.');
    await mongoose.disconnect();
    return;
  }

  const result = await Project.updateMany(
    {
      $or: [
        { ownerId: { $exists: false } },
        { ownerId: null }
      ]
    },
    {
      $set: { ownerId: targetUser._id }
    }
  );

  console.log(`Successfully migrated ${result.modifiedCount} project(s) to ownerId: ${targetUser._id}`);
  await mongoose.disconnect();
}

migrate().catch(err => {
  console.error('Migration failed:', err);
  process.exit(1);
});
