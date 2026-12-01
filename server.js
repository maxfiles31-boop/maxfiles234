
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const dotenv = require("dotenv");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { pipeline } = require("stream/promises");
const { Storage } = require("megajs");

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// ---------- SETTINGS ----------

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "files.json");
const TEMP_DIR = "/tmp/maxfiles-uploads";

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(TEMP_DIR, { recursive: true });

if (!process.env.JWT_SECRET) {
  throw new Error("JWT_SECRET is missing");
}

if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
  throw new Error("Admin credentials are missing");
}

const allowedOrigins = (process.env.FRONTEND_ORIGIN || "")
  .split(",")
  .map(x => x.trim())
  .filter(Boolean);

app.use(helmet());

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    callback(new Error("Origin not allowed"));
  },
  credentials: true
}));

app.use(express.json({ limit: "2mb" }));
app.use(cookieParser());

// ---------- JSON DATABASE ----------

let files = [];

function loadFiles() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const data = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      files = Array.isArray(data) ? data : [];
    }
  } catch (error) {
    console.error("JSON load error:", error.message);
    files = [];
  }
}

function saveFiles() {
  const tempFile = DATA_FILE + ".tmp";
  fs.writeFileSync(tempFile, JSON.stringify(files, null, 2));
  fs.renameSync(tempFile, DATA_FILE);
}

loadFiles();

// ---------- HELPERS ----------

function safeName(name) {
  return path.basename(String(name || "file"))
    .replace(/[<>:"/\\|?*\x00-\x1F]/g, "_")
    .slice(0, 200);
}

function validMegaLink(url) {
  try {
    const u = new URL(url);
    return (
      u.protocol === "https:" &&
      ["mega.nz", "mega.io"].includes(u.hostname) &&
      /^\/(file|folder)\//.test(u.pathname)
    );
  } catch {
    return false;
  }
}

function publicFile(f) {
  const { mega_file_id, ...safe } = f;
  return safe;
}

// ---------- ADMIN AUTH ----------

function makeToken() {
  return jwt.sign(
    { email: process.env.ADMIN_EMAIL },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function auth(req, res, next) {
  const token = req.cookies.maxfiles_session;

  if (!token) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  try {
    req.admin = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Session expired" });
  }
}

app.post("/api/admin/login", (req, res) => {
  const { email, password } = req.body || {};

  if (
    email !== process.env.ADMIN_EMAIL ||
    password !== process.env.ADMIN_PASSWORD
  ) {
    return res.status(401).json({ error: "Invalid login details" });
  }

  res.cookie("maxfiles_session", makeToken(), {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });

  res.json({ email: process.env.ADMIN_EMAIL });
});

app.get("/api/admin/me", auth, (req, res) => {
  res.json({ email: req.admin.email });
});

app.post("/api/admin/logout", auth, (req, res) => {
  res.clearCookie("maxfiles_session", {
    httpOnly: true,
    secure: true,
    sameSite: "none"
  });

  res.json({ success: true });
});

// ---------- MEGA CONNECTION ----------

async function getMegaStorage() {
  if (!process.env.MEGA_EMAIL || !process.env.MEGA_PASSWORD) {
    throw new Error("MEGA credentials are not configured");
  }

  const storage = new Storage({
    email: process.env.MEGA_EMAIL,
    password: process.env.MEGA_PASSWORD
  });

  await storage.ready;
  return storage;
}

// ---------- UPLOAD CONFIG ----------

const upload = multer({
  dest: TEMP_DIR,
  limits: {
    fileSize: Number(process.env.MAX_UPLOAD_MB || 500) * 1024 * 1024
  }
});

// ---------- ADMIN UPLOAD TO MEGA ----------

app.post(
  "/api/admin/upload",
  auth,
  upload.single("file"),
  async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ error: "Select a file first" });
    }

    try {
      const storage = await getMegaStorage();
      const fileName = safeName(req.file.originalname);

      const uploadStream = storage.upload({
        name: fileName,
        size: req.file.size
      });

      const [megaFile] = await Promise.all([
        uploadStream.complete,
        pipeline(
          fs.createReadStream(req.file.path),
          uploadStream
        )
      ]);

      const shareLink = await megaFile.link();

      if (!validMegaLink(shareLink)) {
        throw new Error("MEGA returned an invalid share link");
      }

      const record = {
        id: Date.now(),
        file_name: fileName,
        file_size: req.file.size,
        file_type: req.file.mimetype || "application/octet-stream",
        file_format: path.extname(fileName).slice(1).toUpperCase(),
        links: [{
          provider: "MEGA",
          source_url: shareLink,
          download_url: shareLink
        }],
        storage_provider: "MEGA",
        mega_file_id: megaFile.nodeId || null,
        share_token: crypto.randomUUID(),
        upload_status: "completed",
        description: String(req.body.description || "").slice(0, 500),
        category: String(req.body.category || "Movie"),
        series: String(req.body.series || ""),
        sub_category: String(req.body.sub_category || ""),
        language: String(req.body.language || "Hindi"),
        quality: String(req.body.quality || ""),
        season: String(req.body.season || ""),
        episode: String(req.body.episode || ""),
        season_zip: req.body.season_zip === "true",
        created_at: new Date().toISOString()
      };

      files.unshift(record);
      saveFiles();

      res.status(201).json({
        success: true,
        file: publicFile(record),
        download_url: shareLink
      });

    } catch (error) {
      console.error("MEGA upload error:", error.message);
      res.status(500).json({ error: "Upload failed: " + error.message });
    } finally {
      fs.promises.unlink(req.file.path).catch(() => {});
    }
  }
);

// ---------- SAVE FILE DETAILS ----------

app.post("/api/admin/files", auth, (req, res) => {
  const b = req.body || {};
  const links = Array.isArray(b.links) ? b.links : [];

  if (!b.file_name || !links.length) {
    return res.status(400).json({ error: "File name and MEGA link required" });
  }

  if (!links.every(l =>
    l.provider === "MEGA" &&
    validMegaLink(l.source_url)
  )) {
    return res.status(400).json({ error: "Invalid MEGA link" });
  }

  const record = {
    ...b,
    id: Date.now(),
    file_name: safeName(b.file_name),
    share_token: crypto.randomUUID(),
    storage_provider: "MEGA",
    upload_status: "completed",
    created_at: b.created_at || new Date().toISOString()
  };

  files.unshift(record);
  saveFiles();

  res.status(201).json(record);
});

// ---------- ADMIN FILES ----------

app.get("/api/admin/files", auth, (req, res) => {
  res.json(files.map(publicFile));
});

app.get("/api/admin/files/:id", auth, (req, res) => {
  const file = files.find(f => String(f.id) === req.params.id);

  if (!file) {
    return res.status(404).json({ error: "File not found" });
  }

  res.json(publicFile(file));
});

app.put("/api/admin/files/:id", auth, (req, res) => {
  const file = files.find(f => String(f.id) === req.params.id);

  if (!file) {
    return res.status(404).json({ error: "File not found" });
  }

  const b = req.body || {};

  if (b.links) {
    if (!Array.isArray(b.links) || !b.links.every(l =>
      l.provider === "MEGA" && validMegaLink(l.source_url)
    )) {
      return res.status(400).json({ error: "Invalid MEGA link" });
    }
  }

  Object.assign(file, b, {
    id: file.id,
    share_token: file.share_token
  });

  saveFiles();
  res.json(publicFile(file));
});

app.delete("/api/admin/files/:id", auth, (req, res) => {
  const index = files.findIndex(
    f => String(f.id) === req.params.id
  );

  if (index === -1) {
    return res.status(404).json({ error: "File not found" });
  }

  files.splice(index, 1);
  saveFiles();

  res.json({ success: true });
});

// ---------- DASHBOARD ----------

app.get("/api/admin/dashboard", auth, (req, res) => {
  res.json({
    total_files: files.length,
    storage_records: files.length,
    connected: 1,
    success: files.filter(f => f.upload_status === "completed").length,
    failed: files.filter(f => f.upload_status === "failed").length,
    recent: files.slice(0, 5).map(publicFile)
  });
});

app.get("/api/admin/storage", auth, (req, res) => {
  res.json([{
    provider: "MEGA",
    status: process.env.MEGA_EMAIL ? "link" : "unavailable",
    note: "MEGA Cloud Storage"
  }]);
});

// ---------- PUBLIC FILE API ----------

app.get("/api/public/files/:id", (req, res) => {
  const file = files.find(
    f => f.share_token === req.params.id
  );

  if (!file || file.sharing_disabled) {
    return res.status(404).json({ error: "File not found" });
  }

  res.json(publicFile(file));
});

// ---------- HEALTH CHECK ----------

app.get("/", (req, res) => {
  res.send("MaxFiles JSON + MEGA Backend is running");
});

app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    database: "JSON",
    storage: "MEGA"
  });
});

// ---------- ERROR HANDLER ----------

app.use((err, req, res, next) => {
  console.error(err.message);

  if (err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "File is too large" });
  }

  res.status(500).json({ error: "Server error" });
});

app.listen(PORT, () => {
  console.log("MaxFiles Backend running on port " + PORT);
});
