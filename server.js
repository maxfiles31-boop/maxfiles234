
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const { Pool } = require("pg");
const crypto = require("crypto");
require("dotenv").config();

const app = express();

app.use(express.json({ limit: "2mb" }));
app.use(cookieParser());

const allowedOrigins = (process.env.ALLOWED_ORIGIN || "")
  .split(",")
  .map(x => x.trim())
  .filter(Boolean);

app.use(cors({
  origin: function (origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("Origin not allowed"));
  },
  credentials: true
}));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = process.env.ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

function sendError(res, status, message) {
  return res.status(status).json({ error: message });
}

function makeFile(row) {
  return {
    ...(row.data || {}),
    id: row.id,
    share_token: row.share_token
  };
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS files (
      id BIGSERIAL PRIMARY KEY,
      share_token TEXT UNIQUE NOT NULL,
      data JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);
}

function makeToken() {
  return crypto.randomBytes(18).toString("hex");
}

function auth(req, res, next) {
  const token = req.cookies.maxfiles_session;

  if (!token) {
    return sendError(res, 401, "Unauthorized");
  }

  try {
    req.admin = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return sendError(res, 401, "Session expired");
  }
}

function validMegaLinks(links) {
  if (!Array.isArray(links) || links.length === 0) return false;

  return links.every(link =>
    link &&
    link.provider === "MEGA" &&
    typeof link.source_url === "string" &&
    /^https:\/\/mega\.(nz|io)\/(file|folder)\//i.test(link.source_url)
  );
}

app.get("/", (req, res) => {
  res.send("MaxFiles Backend API is running!");
});

app.get("/api/health", (req, res) => {
  res.json({ success: true, message: "MaxFiles API is working" });
});

/* ADMIN LOGIN */
app.post("/api/admin/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (
      email !== ADMIN_EMAIL ||
      typeof password !== "string" ||
      password !== ADMIN_PASSWORD
    ) {
      return sendError(res, 401, "Invalid email or password");
    }

    const token = jwt.sign(
      { email: ADMIN_EMAIL },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.cookie("maxfiles_session", token, {
      httpOnly: true,
      secure: true,
      sameSite: "none",
      maxAge: 7 * 24 * 60 * 60 * 1000
    });

    res.json({ success: true, email: ADMIN_EMAIL });
  } catch (err) {
    sendError(res, 500, "Login failed");
  }
});

/* CHECK ADMIN SESSION */
app.get("/api/admin/me", auth, (req, res) => {
  res.json({ email: req.admin.email });
});

/* ADMIN LOGOUT */
app.post("/api/admin/logout", auth, (req, res) => {
  res.clearCookie("maxfiles_session", {
    httpOnly: true,
    secure: true,
    sameSite: "none"
  });

  res.json({ success: true });
});

/* DASHBOARD */
app.get("/api/admin/dashboard", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, share_token, data FROM files ORDER BY id DESC"
    );

    const files = result.rows.map(makeFile);

    res.json({
      total_files: files.length,
      storage_records: files.length,
      connected: 1,
      success: files.filter(f => f.upload_status === "completed").length,
      failed: files.filter(f => f.upload_status === "failed").length,
      recent: files.slice(0, 5)
    });
  } catch (err) {
    sendError(res, 500, "Dashboard error");
  }
});

/* STORAGE STATUS */
app.get("/api/admin/storage", auth, (req, res) => {
  res.json([
    {
      provider: "MEGA",
      status: "link",
      note: "MEGA share links are saved by MaxFiles."
    }
  ]);
});

/* GET ALL FILES */
app.get("/api/admin/files", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, share_token, data FROM files ORDER BY id DESC"
    );

    res.json(result.rows.map(makeFile));
  } catch (err) {
    sendError(res, 500, "Could not load files");
  }
});

/* ADD FILE */
app.post("/api/admin/files", auth, async (req, res) => {
  try {
    const b = req.body || {};

    if (!b.file_name || !String(b.file_name).trim()) {
      return sendError(res, 400, "File name is required");
    }

    if (!Number.isFinite(Number(b.file_size)) || Number(b.file_size) <= 0) {
      return sendError(res, 400, "Valid file size is required");
    }

    if (!validMegaLinks(b.links)) {
      return sendError(res, 400, "Valid MEGA link is required");
    }

    const shareToken = makeToken();

    const data = {
      file_name: String(b.file_name).trim(),
      file_size: Number(b.file_size),
      file_type: b.file_type || "application/octet-stream",
      file_format: b.file_format || "",
      links: b.links,
      storage_provider: "MEGA",
      description: b.description || "",
      category: b.category || "",
      series: b.series || "",
      sub_category: b.sub_category || "",
      language: b.language || "",
      quality: b.quality || "",
      season: b.season || "",
      episode: b.episode || "",
      season_zip: Boolean(b.season_zip),
      upload_status: "completed",
      created_at: b.created_at || new Date().toISOString()
    };

    const result = await pool.query(
      `INSERT INTO files (share_token, data)
       VALUES ($1, $2)
       RETURNING id, share_token, data`,
      [shareToken, data]
    );

    res.status(201).json(makeFile(result.rows[0]));
  } catch (err) {
    sendError(res, 500, "Could not save file");
  }
});

/* GET ONE FILE - ADMIN */
app.get("/api/admin/files/:id", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, share_token, data FROM files WHERE id = $1",
      [req.params.id]
    );

    if (!result.rows.length) {
      return sendError(res, 404, "File not found");
    }

    res.json(makeFile(result.rows[0]));
  } catch (err) {
    sendError(res, 500, "Could not load file");
  }
});

/* EDIT FILE */
app.put("/api/admin/files/:id", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, share_token, data FROM files WHERE id = $1",
      [req.params.id]
    );

    if (!result.rows.length) {
      return sendError(res, 404, "File not found");
    }

    const oldFile = makeFile(result.rows[0]);
    const b = req.body || {};

    if (b.links !== undefined && !validMegaLinks(b.links)) {
      return sendError(res, 400, "Valid MEGA link is required");
    }

    const updated = {
      ...oldFile,
      ...b,
      id: undefined,
      share_token: undefined,
      storage_provider: "MEGA"
    };

    const saved = await pool.query(
      "UPDATE files SET data = $1 WHERE id = $2 RETURNING id, share_token, data",
      [updated, req.params.id]
    );

    res.json(makeFile(saved.rows[0]));
  } catch (err) {
    sendError(res, 500, "Could not update file");
  }
});

/* DELETE FILE */
app.delete("/api/admin/files/:id", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "DELETE FROM files WHERE id = $1",
      [req.params.id]
    );

    if (!result.rowCount) {
      return sendError(res, 404, "File not found");
    }

    res.json({ success: true });
  } catch (err) {
    sendError(res, 500, "Could not delete file");
  }
});

/* PUBLIC SHARE / DOWNLOAD PAGE */
app.get("/api/public/files/:id", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, share_token, data FROM files WHERE share_token = $1",
      [req.params.id]
    );

    if (!result.rows.length) {
      return sendError(res, 404, "File not found");
    }

    res.json(makeFile(result.rows[0]));
  } catch (err) {
    sendError(res, 500, "Could not load public file");
  }
});

/* NOT FOUND */
app.use((req, res) => {
  sendError(res, 404, "API route not found");
});

/* START SERVER */
async function start() {
  if (!process.env.DATABASE_URL || !JWT_SECRET ||
      !ADMIN_EMAIL || !ADMIN_PASSWORD) {
    throw new Error("Missing required environment variables");
  }

  await initDatabase();

  app.listen(PORT, () => {
    console.log("MaxFiles API running on port " + PORT);
  });
}

start().catch(err => {
  console.error("Server startup failed:", err.message);
  process.exit(1);
});
