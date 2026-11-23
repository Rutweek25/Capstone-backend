const fs = require('fs');
const multer = require('multer');
const path = require('path');
const crypto = require('crypto');

const uploadDir = path.join(__dirname, '../../uploads');

// The upload page promises 200 MB; v1 enforced 50 MB, so a 60 MB project ZIP (typically one
// that still contains node_modules) was rejected with a bare "File too large".
// Override with MAX_UPLOAD_MB in backend/.env.
const MAX_UPLOAD_MB = Number(process.env.MAX_UPLOAD_MB) > 0 ? Number(process.env.MAX_UPLOAD_MB) : 200;

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    // uploads/ is git-ignored, so a fresh clone or a ZIP of the project has no such folder, and
    // multer does not create a destination returned by a function: create it on demand.
    fs.mkdir(uploadDir, { recursive: true }, (err) => cb(err || null, uploadDir));
  },
  filename: function (req, file, cb) {
    const id = crypto.randomBytes(8).toString('hex');
    cb(null, `${id}-${file.originalname}`);
  }
});

const fileFilter = (req, file, cb) => {
  const allowed = ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'];
  const ext = path.extname(file.originalname).toLowerCase();
  if (!allowed.includes(file.mimetype) && ext !== '.zip') {
    const err = new Error('Only ZIP files are allowed');
    err.status = 400;
    return cb(err, false);
  }
  cb(null, true);
};

const upload = multer({
  storage,
  limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024 },
  fileFilter
});

/**
 * HTTP response for an upload error, or null if the error did not come from the upload.
 * Used by the app's error handler so the dashboard shows an actionable message.
 */
function uploadErrorResponse(err) {
  if (!err) return null;
  if (err.code === 'LIMIT_FILE_SIZE') {
    return {
      status: 413,
      body: {
        code: err.code,
        message: `The ZIP is larger than the ${MAX_UPLOAD_MB} MB upload limit. SDSCC only reads package.json and package-lock.json, so zip the project without node_modules, or raise MAX_UPLOAD_MB in backend/.env.`
      }
    };
  }
  if (err.name === 'MulterError') return { status: 400, body: { code: err.code, message: err.message } };
  return null;
}

module.exports = upload;
module.exports.maxUploadMb = MAX_UPLOAD_MB;
module.exports.uploadErrorResponse = uploadErrorResponse;
