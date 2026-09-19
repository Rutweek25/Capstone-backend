const multer = require('multer');
const path = require('path');
const crypto = require('crypto');

const uploadDir = path.join(__dirname, '../../uploads');

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, uploadDir);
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
    return cb(new Error('Only ZIP files are allowed'), false);
  }
  cb(null, true);
};

const upload = multer({
  storage,
  limits: { fileSize: 50 * 1024 * 1024 },
  fileFilter
});

module.exports = upload;
