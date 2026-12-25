require("dotenv").config();

const fs = require("fs");
const crypto = require("crypto");
const path = require("path");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const nodemailer = require("nodemailer");
const { rateLimit } = require("express-rate-limit");
const { z } = require("zod");

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "20kb" }));

const allowedOrigins = new Set([
  "https://dial-for-help.onrender.com",
  "http://localhost:3000",
  ...(process.env.FRONTEND_ORIGINS || "").split(",").map((value) => value.trim()).filter(Boolean)
]);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.has(origin)) return callback(null, true);
    return callback(new Error("Origin is not allowed by CORS"));
  },
  methods: ["GET", "POST", "PATCH", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

const contactLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: "draft-7", legacyHeaders: false, message: { error: "Too many messages. Please try again later." } });

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many attempts. Please try again later." }
});

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === "true" ? { rejectUnauthorized: false } : undefined,
      max: 5,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000
    })
  : null;

let dbReady = false;

function requireDatabase(req, res, next) {
  if (!pool || !dbReady) {
    return res.status(503).json({ error: "The database is not ready yet. Please try again shortly." });
  }
  next();
}

function requireJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 32) {
    const error = new Error("Authentication is not configured on this server.");
    error.status = 503;
    throw error;
  }
  return secret;
}

function createToken(user) {
  return jwt.sign(
    { sub: String(user.id), role: user.role, publicId: user.public_id },
    requireJwtSecret(),
    { expiresIn: "7d", issuer: "dial-for-help-api", audience: "dial-for-help" }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Please sign in to continue." });

  try {
    const payload = jwt.verify(token, requireJwtSecret(), {
      issuer: "dial-for-help-api",
      audience: "dial-for-help"
    });
    req.auth = { userId: Number(payload.sub), role: payload.role, publicId: payload.publicId };
    return next();
  } catch (error) {
    return res.status(error.status || 401).json({
      error: error.status === 503 ? error.message : "Your session is invalid or has expired."
    });
  }
}

function optionalAuthenticate(req, res, next) {
  const h=req.headers.authorization||""; const t=h.startsWith("Bearer ")?h.slice(7):""; if(!t)return next();
  try { const p=jwt.verify(t,requireJwtSecret(),{issuer:"dial-for-help-api",audience:"dial-for-help"}); req.auth={userId:Number(p.sub),role:p.role,publicId:p.publicId}; return next(); }
  catch { return res.status(401).json({error:"Your session is invalid or has expired."}); }
}

function allowRoles(...roles) {
  return (req, res, next) => {
    if (!req.auth || !roles.includes(req.auth.role)) {
      return res.status(403).json({ error: "You do not have permission to perform this action." });
    }
    next();
  };
}

async function nextPublicId(client, prefix) {
  const result = await client.query(
    `INSERT INTO id_counters(prefix, last_value) VALUES ($1, 1)
     ON CONFLICT(prefix) DO UPDATE SET last_value = id_counters.last_value + 1
     RETURNING last_value`,
    [prefix]
  );
  return `DHP-${prefix}-${String(result.rows[0].last_value).padStart(6, "0")}`;
}

const contactSchema = z.object({ name: z.string().trim().min(2).max(80), email: z.string().trim().email().max(254), subject: z.string().trim().min(3).max(120), message: z.string().trim().min(10).max(2000) });

const registerSchema = z.object({
  fullName: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(254),
  phone: z.string().trim().min(8).max(20).regex(/^[0-9+() .-]+$/),
  password: z.string().min(10).max(72),
  role: z.literal("customer").default("customer"),
  businessName: z.string().trim().max(120).optional(),
  city: z.string().trim().min(2).max(80).optional()
});

const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(72)
});

const requestSchema = z.object({
  requestType: z.enum(["service", "hotel", "food"]),
  category: z.string().trim().min(2).max(80),
  details: z.string().trim().min(5).max(1200),
  city: z.string().trim().min(2).max(80),
  area: z.string().trim().max(100).optional()
});

function userView(user) {
  return {
    id: user.public_id,
    name: user.full_name,
    email: user.email,
    phone: user.phone,
    role: user.role,
    businessName: user.business_name || null,
    city: user.city || null,
    createdAt: user.created_at
  };
}

async function initializeDatabase() {
  if (!pool) {
    console.warn("DATABASE_URL is not configured; API is running in setup mode.");
    return;
  }

  const schema = fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8");
  await pool.query(schema);
  dbReady = true;
  console.log("Database schema initialized; persistent requests, contact inbox and chat are ready.");

  // Admin accounts are provisioned only from private Render environment variables.
  // Two admin slots are supported now; no public admin registration endpoint exists.
  const adminAccounts = [
    {
      email: (process.env.ADMIN_EMAIL || "").trim().toLowerCase(),
      password: process.env.ADMIN_PASSWORD || "",
      name: (process.env.ADMIN_NAME || "Dial for Help Admin 1").trim()
    },
    {
      email: (process.env.ADMIN2_EMAIL || "").trim().toLowerCase(),
      password: process.env.ADMIN2_PASSWORD || "",
      name: (process.env.ADMIN2_NAME || "Dial for Help Admin 2").trim()
    }
  ];

  for (const account of adminAccounts) {
    if (!account.email && !account.password) continue;
    if (!account.email || account.password.length < 12) {
      console.error("An admin account was skipped: provide its email and a password of at least 12 characters.");
      continue;
    }

    const existing = await pool.query("SELECT id, role FROM users WHERE email = $1", [account.email]);
    const hash = await bcrypt.hash(account.password, 12);
    if (existing.rowCount) {
      // A matching email in private Render admin configuration is an explicit owner-authorized
      // admin assignment. Upgrade that exact account and rotate its password to the private value.
      await pool.query(
        "UPDATE users SET role = 'admin', full_name = $2, password_hash = $3, is_active = TRUE WHERE id = $1",
        [existing.rows[0].id, account.name, hash]
      );
      console.log("Configured admin account verified and updated.");
      continue;
    }
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const publicId = await nextPublicId(client, "A");
      await client.query(
        `INSERT INTO users(public_id, full_name, email, phone, password_hash, role)
         VALUES($1, $2, $3, $4, $5, 'admin')`,
        [publicId, account.name, account.email, "Not provided", hash]
      );
      await client.query("COMMIT");
      console.log("A private admin account was provisioned from server environment configuration.");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }
}

app.get("/health", async (req, res) => {
  if (!pool) {
    return res.status(503).json({ status: "starting", database: "not_configured" });
  }
  if (!dbReady) {
    return res.status(503).json({ status: "starting", database: "initializing" });
  }
  try {
    await pool.query("SELECT 1");
    return res.status(200).json({ status: "ok", database: "connected" });
  } catch {
    return res.status(503).json({ status: "starting", database: "unavailable" });
  }
});

app.get("/api/v1/public-config", (req, res) => {
  res.json({
    contactEmail: "shivaprojects00@gmail.com",
    googleLoginEnabled: Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET),
    facebookLoginEnabled: Boolean(process.env.FACEBOOK_APP_ID && process.env.FACEBOOK_APP_SECRET),
    whatsappNumber: (process.env.WHATSAPP_NUMBER || "6394689228").replace(/[^0-9]/g, "")
  });
});

app.post("/api/v1/contact", contactLimiter, async (req, res) => {
  const parsed = contactSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Please check your contact details and message." });
  const { name, email, subject, message } = parsed.data;
  let saved = false;
  if (pool && dbReady) {
    try {
      await pool.query(
        "INSERT INTO contact_messages(customer_name,customer_email,subject,message) VALUES($1,$2,$3,$4)",
        [name,email,subject,message]
      );
      saved = true;
    } catch (error) {
      console.error("Contact message database save failed:", error.message);
    }
  }
  const { SMTP_HOST, SMTP_USER, SMTP_PASS } = process.env;
  if (SMTP_HOST && SMTP_USER && SMTP_PASS) {
    const port = Number(process.env.SMTP_PORT || 465);
    const transporter = nodemailer.createTransport({
      host: SMTP_HOST, port,
      secure: process.env.SMTP_SECURE ? process.env.SMTP_SECURE === "true" : port === 465,
      auth: { user: SMTP_USER, pass: SMTP_PASS },
      connectionTimeout: 8000, greetingTimeout: 8000, socketTimeout: 12000
    });
    try {
      await transporter.sendMail({
        from: { name: "Dial for Help Website", address: SMTP_USER },
        to: "shivaprojects00@gmail.com",
        replyTo: { name, address: email },
        subject: "[Dial for Help] " + subject,
        text: "New website contact message\n\nName: " + name + "\nCustomer email: " + email + "\nSubject: " + subject + "\n\nMessage:\n" + message
      });
      if (saved) return res.status(201).json({ message: "Message received and saved. Our team will contact you soon." });
      return res.status(202).json({ message: "Email delivery was accepted, but the message could not be saved to the admin inbox. Please contact our team again if you do not receive a reply." });
    } catch (error) {
      console.error("Contact email delivery failed:", error.message);
      if (saved) return res.status(201).json({ message: "Message received and saved. Email notification is delayed; our team can still read it in the admin panel." });
    }
  }
  if (saved) return res.status(201).json({ message: "Message received and saved. Our team will read it in the admin panel." });
  return res.status(503).json({ error: "Message was not saved. Please try again or contact us on WhatsApp." });
});

app.get("/api/v1", (req, res) => {
  res.json({ name: "Dial for Help API", version: "1.0.0", status: "available" });
});

app.post("/api/v1/auth/register", authLimiter, requireDatabase, async (req, res, next) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Please check the registration details.", fields: parsed.error.flatten().fieldErrors });
  }

  const data = parsed.data;
  // Public registration is customer-only. Provider and admin accounts are never self-created.
  const email = data.email.toLowerCase();
  const prefix = "C";
  const client = await pool.connect();

  try {
    await client.query("BEGIN");
    const existing = await client.query("SELECT id FROM users WHERE email = $1", [email]);
    if (existing.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "An account with this email already exists." });
    }

    const publicId = await nextPublicId(client, prefix);
    const passwordHash = await bcrypt.hash(data.password, 12);
    const result = await client.query(
      `INSERT INTO users(public_id, full_name, email, phone, password_hash, role, business_name, city)
       VALUES($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, public_id, full_name, email, phone, role, business_name, city, created_at`,
      [publicId, data.fullName, email, data.phone, passwordHash, data.role, data.businessName || null, data.city || null]
    );
    await client.query("COMMIT");
    const user = result.rows[0];
    return res.status(201).json({ message: "Account created successfully.", user: userView(user), token: createToken(user) });
  } catch (error) {
    await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

app.post("/api/v1/auth/login", authLimiter, requireDatabase, async (req, res, next) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Enter a valid email and password." });

  try {
    const result = await pool.query(
      `SELECT id, public_id, full_name, email, phone, password_hash, role, business_name, city, created_at, is_active
       FROM users WHERE email = $1`,
      [parsed.data.email.toLowerCase()]
    );
    const user = result.rows[0];
    if (!user || !user.is_active || user.role !== "customer" || !(await bcrypt.compare(parsed.data.password, user.password_hash))) {
      return res.status(401).json({ error: "Email or password is incorrect." });
    }
    return res.json({ message: "Signed in successfully.", user: userView(user), token: createToken(user) });
  } catch (error) {
    return next(error);
  }
});

// Separate admin-only sign-in. Admin credentials are never accepted by customer login.
app.post("/api/v1/admin/login", authLimiter, requireDatabase, async (req, res, next) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Enter a valid admin email and password." });
  try {
    const result = await pool.query(
      `SELECT id, public_id, full_name, email, phone, password_hash, role, business_name, city, created_at, is_active
       FROM users WHERE email = $1 AND role = 'admin'`,
      [parsed.data.email.toLowerCase()]
    );
    const user = result.rows[0];
    if (!user || !user.is_active || !(await bcrypt.compare(parsed.data.password, user.password_hash))) {
      return res.status(401).json({ error: "Admin email or password is incorrect." });
    }
    return res.json({ message: "Admin signed in successfully.", user: userView(user), token: createToken(user) });
  } catch (error) {
    return next(error);
  }
});

app.get("/api/v1/auth/me", requireDatabase, authenticate, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT public_id, full_name, email, phone, role, business_name, city, created_at
       FROM users WHERE id = $1 AND is_active = TRUE`,
      [req.auth.userId]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Account not found." });
    return res.json({ user: userView(result.rows[0]) });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/v1/requests", requireDatabase, authenticate, allowRoles("customer"), async (req, res, next) => {
  const parsed = requestSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Please check the request details.", fields: parsed.error.flatten().fieldErrors });
  }

  const data = parsed.data;
  const expectedType = { hotel: "hotel_partner", food: "food_partner", service: "service_provider" }[data.requestType];
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const publicId = await nextPublicId(client, "R");
    const result = await client.query(
      `INSERT INTO service_requests(public_id, requester_user_id, request_type, category, details, city, area)
       VALUES($1, $2, $3, $4, $5, $6, $7)
       RETURNING public_id, request_type, category, details, city, area, status, created_at`,
      [publicId, req.auth.userId, data.requestType, data.category, data.details, data.city, data.area || null]
    );
    await client.query("COMMIT");
    return res.status(201).json({ message: "Your request has been received.", request: result.rows[0], matchingPartnerRole: expectedType });
  } catch (error) {
    await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

app.get("/api/v1/requests/mine", requireDatabase, authenticate, allowRoles("customer"), async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT * FROM (
         SELECT r.public_id, r.request_type, r.category, r.details, r.city, r.area, r.status, r.created_at,
                p.public_id AS provider_id, p.full_name AS provider_name, p.business_name AS provider_business
         FROM service_requests r
         LEFT JOIN users p ON p.id = r.provider_user_id
         WHERE r.requester_user_id = $1
         UNION ALL
         SELECT g.public_id, g.request_type, g.category, g.details, g.city, g.area, g.status, g.created_at,
                NULL::text AS provider_id, NULL::text AS provider_name, NULL::text AS provider_business
         FROM guest_requests g
         WHERE g.customer_user_id = $1
       ) AS customer_requests
       ORDER BY created_at DESC LIMIT 50`,
      [req.auth.userId]
    );
    return res.json({ requests: result.rows });
  } catch (error) {
    return next(error);
  }
});

app.get("/api/v1/provider/requests", requireDatabase, authenticate, allowRoles("service_provider", "hotel_partner", "food_partner"), async (req, res, next) => {
  const requestType = { service_provider: "service", hotel_partner: "hotel", food_partner: "food" }[req.auth.role];
  try {
    const result = await pool.query(
      `SELECT r.public_id, r.request_type, r.category, r.details, r.city, r.area, r.status, r.created_at,
              CASE WHEN r.provider_user_id = $2 THEN u.full_name ELSE NULL END AS customer_name,
              CASE WHEN r.provider_user_id = $2 THEN u.phone ELSE NULL END AS customer_phone
       FROM service_requests r
       JOIN users u ON u.id = r.requester_user_id
       WHERE r.request_type = $1
         AND (r.status = 'pending' OR r.provider_user_id = $2)
       ORDER BY r.created_at DESC LIMIT 50`,
      [requestType, req.auth.userId]
    );
    return res.json({ requests: result.rows });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/v1/provider/requests/:publicId/accept", requireDatabase, authenticate, allowRoles("service_provider", "hotel_partner", "food_partner"), async (req, res, next) => {
  const requestType = { service_provider: "service", hotel_partner: "hotel", food_partner: "food" }[req.auth.role];
  try {
    const result = await pool.query(
      `UPDATE service_requests
       SET provider_user_id = $1, status = 'accepted', updated_at = NOW()
       WHERE public_id = $2 AND request_type = $3 AND status = 'pending' AND provider_user_id IS NULL
       RETURNING public_id, status, updated_at`,
      [req.auth.userId, req.params.publicId, requestType]
    );
    if (!result.rowCount) return res.status(409).json({ error: "This request is no longer available." });
    return res.json({ message: "Request accepted.", request: result.rows[0] });
  } catch (error) {
    return next(error);
  }
});

app.patch("/api/v1/provider/requests/:publicId/status", requireDatabase, authenticate, allowRoles("service_provider", "hotel_partner", "food_partner"), async (req, res, next) => {
  const statusSchema = z.object({ status: z.enum(["in_progress", "completed", "cancelled"]) });
  const parsed = statusSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Choose a valid request status." });

  try {
    const result = await pool.query(
      `UPDATE service_requests SET status = $1, updated_at = NOW()
       WHERE public_id = $2 AND provider_user_id = $3 AND status IN ('accepted', 'in_progress')
       RETURNING public_id, status, updated_at`,
      [parsed.data.status, req.params.publicId, req.auth.userId]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Assigned request not found." });
    return res.json({ message: "Request status updated.", request: result.rows[0] });
  } catch (error) {
    return next(error);
  }
});

app.get("/api/v1/admin/users", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT public_id, full_name, email, phone, role, business_name, city, is_active, created_at
       FROM users ORDER BY created_at DESC LIMIT 200`
    );
    return res.json({ users: result.rows });
  } catch (error) {
    return next(error);
  }
});

app.get("/api/v1/admin/requests", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT r.public_id, r.request_type, r.category, r.details, r.city, r.area, r.status, r.created_at,
              c.public_id AS customer_id, c.full_name AS customer_name, c.phone AS customer_phone,
              p.public_id AS provider_id, p.full_name AS provider_name
       FROM service_requests r
       JOIN users c ON c.id = r.requester_user_id
       LEFT JOIN users p ON p.id = r.provider_user_id
       ORDER BY r.created_at DESC LIMIT 200`
    );
    return res.json({ requests: result.rows });
  } catch (error) {
    return next(error);
  }
});


const guestRequestLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 6, standardHeaders: "draft-7", legacyHeaders: false, message: { error: "Too many requests. Please try again later." } });
const guestRequestSchema = z.object({
  name: z.string().trim().min(2).max(80),
  phone: z.string().trim().min(8).max(20).regex(/^[0-9+() .-]+$/),
  email: z.union([z.string().trim().email().max(254), z.literal("")]).optional(),
  requestType: z.enum(["service", "hotel", "food"]),
  category: z.string().trim().min(2).max(80),
  details: z.string().trim().min(5).max(1200),
  city: z.string().trim().min(2).max(80),
  area: z.string().trim().max(100).optional()
});

app.post("/api/v1/public-requests", guestRequestLimiter, requireDatabase, optionalAuthenticate, async (req, res, next) => {
  const parsed = guestRequestSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Please check your details and try again." });
  const data = parsed.data;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const publicId = await nextPublicId(client, "G");
    const result = await client.query(
      `INSERT INTO guest_requests(public_id, customer_name, customer_phone, customer_email, request_type, category, details, city, area, customer_user_id)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       RETURNING public_id, status, created_at`,
      [publicId, data.name, data.phone, data.email || null, data.requestType, data.category, data.details, data.city, data.area || null, req.auth && req.auth.role === "customer" ? req.auth.userId : null]
    );
    await client.query("COMMIT");
    if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
      const port = Number(process.env.SMTP_PORT || 465);
      const transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST, port, secure: process.env.SMTP_SECURE ? process.env.SMTP_SECURE === "true" : port === 465, auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
      transporter.sendMail({
        from: { name: "Dial for Help Website", address: process.env.SMTP_USER },
        to: "shivaprojects00@gmail.com",
        subject: "[Dial for Help] New customer request " + publicId,
        text: "A new customer request has arrived.\n\nRequest: " + publicId + "\nName: " + data.name + "\nPhone: " + data.phone + "\nEmail: " + (data.email || "Not provided") + "\nType: " + data.requestType + "\nCategory: " + data.category + "\nLocation: " + data.area + ", " + data.city + "\nDetails: " + data.details + "\n\nPlease contact the provider yourself and update the admin dashboard."
      }).catch(error => console.error("New request email failed:", error.message));
    }
    return res.status(201).json({ message: "Request received. Dial for Help will contact you after checking availability.", request: result.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

app.post("/api/v1/public-requests/track", guestRequestLimiter, requireDatabase, async (req, res, next) => {
  const schema = z.object({ requestId: z.string().trim().min(5).max(30), phone: z.string().trim().min(8).max(20) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Enter your request ID and phone number." });
  try {
    const result = await pool.query(
      `SELECT public_id, request_type, category, city, area, status, quoted_price, appointment_time, created_at, updated_at
       FROM guest_requests WHERE public_id = $1 AND regexp_replace(customer_phone, '[^0-9]', '', 'g') = regexp_replace($2, '[^0-9]', '', 'g')`,
      [parsed.data.requestId, parsed.data.phone]
    );
    if (!result.rowCount) return res.status(404).json({ error: "No matching request was found." });
    return res.json({ request: result.rows[0] });
  } catch (error) { return next(error); }
});

app.get("/api/v1/admin/guest-requests", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  try {
    const result = await pool.query("SELECT * FROM guest_requests ORDER BY created_at DESC LIMIT 300");
    return res.json({ requests: result.rows });
  } catch (error) { return next(error); }
});

app.patch("/api/v1/admin/guest-requests/:publicId", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  const schema = z.object({
    status: z.enum(["pending", "provider_contacted", "availability_confirmed", "booking_confirmed", "completed", "cancelled"]),
    adminNotes: z.string().trim().max(1500).optional(),
    providerName: z.string().trim().max(120).optional(),
    quotedPrice: z.string().trim().max(80).optional(),
    appointmentTime: z.string().trim().max(120).optional()
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid booking update." });
  try {
    const d = parsed.data;
    const result = await pool.query(
      `UPDATE guest_requests SET status=$1, admin_notes=$2, provider_name=$3, quoted_price=$4, appointment_time=$5, updated_at=NOW()
       WHERE public_id=$6 RETURNING public_id,status,updated_at`,
      [d.status, d.adminNotes || null, d.providerName || null, d.quotedPrice || null, d.appointmentTime || null, req.params.publicId]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Request not found." });
    return res.json({ message: "Request updated.", request: result.rows[0] });
  } catch (error) { return next(error); }
});


app.get("/api/v1/admin/providers", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  try {
    const result = await pool.query("SELECT id, provider_name, business_name, phone, email, category, city, availability, admin_notes, created_at FROM provider_contacts ORDER BY created_at DESC LIMIT 300");
    return res.json({ providers: result.rows });
  } catch (error) { return next(error); }
});

app.post("/api/v1/admin/providers", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  const schema = z.object({
    providerName: z.string().trim().min(2).max(100),
    businessName: z.string().trim().max(120).optional(),
    phone: z.string().trim().min(8).max(20).regex(/^[0-9+() .-]+$/),
    email: z.union([z.string().trim().email().max(254), z.literal("")]).optional(),
    category: z.string().trim().min(2).max(100),
    city: z.string().trim().min(2).max(80),
    availability: z.string().trim().max(120).optional(),
    adminNotes: z.string().trim().max(1000).optional()
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Please check provider details." });
  const d = parsed.data;
  try {
    const result = await pool.query(
      `INSERT INTO provider_contacts(provider_name,business_name,phone,email,category,city,availability,admin_notes)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING id,provider_name,business_name,phone,email,category,city,availability,admin_notes,created_at`,
      [d.providerName,d.businessName || null,d.phone,d.email || null,d.category,d.city,d.availability || null,d.adminNotes || null]
    );
    return res.status(201).json({ message: "Provider saved in your private directory.", provider: result.rows[0] });
  } catch (error) { return next(error); }
});


const chatHistoryLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 35, standardHeaders: "draft-7", legacyHeaders: false, message: { error: "Too many chat history checks. Please wait and try again." } });
const chatSendLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: "draft-7", legacyHeaders: false, message: { error: "Too many chat messages. Please wait and try again." } });
const chatMessageSchema = z.object({
  requestId: z.string().trim().min(5).max(30),
  phone: z.string().trim().min(8).max(20),
  message: z.string().trim().min(1).max(2000).optional()
});

app.post("/api/v1/public-requests/chat/history", chatHistoryLimiter, requireDatabase, async (req, res, next) => {
  const parsed = chatMessageSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Enter a valid request ID and phone number." });
  try {
    const found = await pool.query(
      `SELECT id FROM guest_requests WHERE public_id=$1 AND regexp_replace(customer_phone,'[^0-9]','','g')=regexp_replace($2,'[^0-9]','','g')`,
      [parsed.data.requestId, parsed.data.phone]
    );
    if (!found.rowCount) return res.status(404).json({ error: "Request ID and phone number do not match." });
    const messages = await pool.query(
      "SELECT sender_role,message,created_at FROM guest_chat_messages WHERE guest_request_id=$1 ORDER BY created_at ASC LIMIT 300",
      [found.rows[0].id]
    );
    return res.json({ messages: messages.rows });
  } catch (error) { return next(error); }
});

app.post("/api/v1/public-requests/chat/send", chatSendLimiter, requireDatabase, async (req, res, next) => {
  const parsed = chatMessageSchema.extend({ message: z.string().trim().min(1).max(2000) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Write a message (maximum 2000 characters)." });
  try {
    const found = await pool.query(
      `SELECT id FROM guest_requests WHERE public_id=$1 AND regexp_replace(customer_phone,'[^0-9]','','g')=regexp_replace($2,'[^0-9]','','g')`,
      [parsed.data.requestId, parsed.data.phone]
    );
    if (!found.rowCount) return res.status(404).json({ error: "Request ID and phone number do not match." });
    const result = await pool.query(
      "INSERT INTO guest_chat_messages(guest_request_id,sender_role,message) VALUES($1,'customer',$2) RETURNING sender_role,message,created_at",
      [found.rows[0].id, parsed.data.message]
    );
    return res.status(201).json({ message: result.rows[0] });
  } catch (error) { return next(error); }
});

app.get("/api/v1/admin/contact-messages", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  try {
    const result = await pool.query("SELECT id,customer_name,customer_email,subject,message,created_at FROM contact_messages ORDER BY created_at DESC LIMIT 300");
    return res.json({ messages: result.rows });
  } catch (error) { return next(error); }
});

app.get("/api/v1/admin/chats", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT g.public_id,g.customer_name,g.customer_phone,g.category,g.city,g.status,
        COUNT(m.id)::int AS message_count,MAX(m.created_at) AS last_message_at,
        (SELECT message FROM guest_chat_messages x WHERE x.guest_request_id=g.id ORDER BY x.created_at DESC LIMIT 1) AS last_message
       FROM guest_requests g JOIN guest_chat_messages m ON m.guest_request_id=g.id
       GROUP BY g.id ORDER BY MAX(m.created_at) DESC LIMIT 200`
    );
    return res.json({ chats: result.rows });
  } catch (error) { return next(error); }
});

app.get("/api/v1/admin/chats/:publicId", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  try {
    const found = await pool.query("SELECT id FROM guest_requests WHERE public_id=$1",[req.params.publicId]);
    if (!found.rowCount) return res.status(404).json({ error: "Request not found." });
    const messages = await pool.query(
      "SELECT sender_role,message,created_at FROM guest_chat_messages WHERE guest_request_id=$1 ORDER BY created_at ASC LIMIT 300",
      [found.rows[0].id]
    );
    return res.json({ messages: messages.rows });
  } catch (error) { return next(error); }
});

app.post("/api/v1/admin/chats/:publicId", requireDatabase, authenticate, allowRoles("admin"), async (req, res, next) => {
  const parsed = z.object({ message: z.string().trim().min(1).max(2000) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Write a message (maximum 2000 characters)." });
  try {
    const found = await pool.query("SELECT id FROM guest_requests WHERE public_id=$1",[req.params.publicId]);
    if (!found.rowCount) return res.status(404).json({ error: "Request not found." });
    const result = await pool.query(
      "INSERT INTO guest_chat_messages(guest_request_id,sender_role,message) VALUES($1,'admin',$2) RETURNING sender_role,message,created_at",
      [found.rows[0].id, parsed.data.message]
    );
    return res.status(201).json({ message: result.rows[0] });
  } catch (error) { return next(error); }
});


const OAUTH_FRONTEND="https://dial-for-help.onrender.com/customer.html";
const OAUTH_API="https://dial-for-help-api.onrender.com";
const OAUTH_COOKIE="dh_oauth_state";
function cookieValue(req,name){const p=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));return p?decodeURIComponent(p.slice(name.length+1)):"";}
function setOAuthCookie(res,t){res.setHeader("Set-Cookie",OAUTH_COOKIE+"="+encodeURIComponent(t)+"; HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth; Max-Age=600");}
function clearOAuthCookie(res){res.setHeader("Set-Cookie",OAUTH_COOKIE+"=; HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth; Max-Age=0");}
function makeOAuthState(provider,extra={}){const nonce=crypto.randomBytes(24).toString("hex");return {nonce,token:jwt.sign({provider,nonce,...extra},requireJwtSecret(),{expiresIn:"10m",issuer:"dial-for-help-oauth",audience:"dial-for-help-oauth"})};}
function oauthReady(p){return p==="google"?Boolean(process.env.GOOGLE_CLIENT_ID&&process.env.GOOGLE_CLIENT_SECRET):Boolean(process.env.FACEBOOK_APP_ID&&process.env.FACEBOOK_APP_SECRET);}
function oauthUrl(p,state){
 if(p==="google"){const u=new URL("https://accounts.google.com/o/oauth2/v2/auth");u.search=new URLSearchParams({client_id:process.env.GOOGLE_CLIENT_ID,redirect_uri:OAUTH_API+"/api/v1/auth/google/callback",response_type:"code",scope:"openid email profile",state,prompt:"select_account"}).toString();return u.toString();}
 const u=new URL("https://www.facebook.com/v22.0/dialog/oauth");u.search=new URLSearchParams({client_id:process.env.FACEBOOK_APP_ID,redirect_uri:OAUTH_API+"/api/v1/auth/facebook/callback",response_type:"code",scope:"email,public_profile",state}).toString();return u.toString();
}
async function oauthProfile(provider,code){
 if(provider==="google"){
  const tr=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({code,client_id:process.env.GOOGLE_CLIENT_ID,client_secret:process.env.GOOGLE_CLIENT_SECRET,redirect_uri:OAUTH_API+"/api/v1/auth/google/callback",grant_type:"authorization_code"})});
  const tokens=await tr.json();if(!tr.ok||!tokens.id_token)throw new Error("Google sign-in could not be verified.");
  const vr=await fetch("https://oauth2.googleapis.com/tokeninfo?id_token="+encodeURIComponent(tokens.id_token));const p=await vr.json();
  if(!vr.ok||p.aud!==process.env.GOOGLE_CLIENT_ID||!["accounts.google.com","https://accounts.google.com"].includes(p.iss)||p.email_verified!=="true"||!p.sub||!p.email)throw new Error("Google account verification failed.");
  return {id:p.sub,email:p.email.toLowerCase(),name:p.name||p.given_name||"Customer"};
 }
 const tu=new URL("https://graph.facebook.com/v22.0/oauth/access_token");tu.search=new URLSearchParams({client_id:process.env.FACEBOOK_APP_ID,client_secret:process.env.FACEBOOK_APP_SECRET,redirect_uri:OAUTH_API+"/api/v1/auth/facebook/callback",code}).toString();
 const tr=await fetch(tu);const tk=await tr.json();if(!tr.ok||!tk.access_token)throw new Error("Facebook sign-in could not be verified.");
 const mu=new URL("https://graph.facebook.com/me");mu.search=new URLSearchParams({fields:"id,name,email",access_token:tk.access_token}).toString();const mr=await fetch(mu);const p=await mr.json();
 if(!mr.ok||!p.id||!p.email)throw new Error("Facebook did not provide an email. Please use email sign-in.");
 return {id:p.id,email:p.email.toLowerCase(),name:p.name||"Customer"};
}
async function saveOAuthCustomer(provider,p){
 const c=await pool.connect();try{await c.query("BEGIN");
  const found=await c.query("SELECT u.* FROM oauth_accounts a JOIN users u ON u.id=a.user_id WHERE a.provider=$1 AND a.provider_user_id=$2",[provider,p.id]);
  if(found.rowCount){const u=found.rows[0];if(u.role!=="customer"||!u.is_active)throw new Error("This account cannot use customer sign-in.");await c.query("COMMIT");return u;}
  const duplicate=await c.query("SELECT id FROM users WHERE email=$1",[p.email]);if(duplicate.rowCount)throw new Error("An account already uses this email. Sign in with that account first.");
  const publicId=await nextPublicId(c,"C");const ph=await bcrypt.hash(crypto.randomBytes(48).toString("hex"),12);
  const ins=await c.query("INSERT INTO users(public_id,full_name,email,phone,password_hash,role) VALUES($1,$2,$3,'Not provided',$4,'customer') RETURNING *",[publicId,p.name,p.email,ph]);
  await c.query("INSERT INTO oauth_accounts(user_id,provider,provider_user_id,provider_email) VALUES($1,$2,$3,$4)",[ins.rows[0].id,provider,p.id,p.email]);await c.query("COMMIT");return ins.rows[0];
 }catch(e){await c.query("ROLLBACK");throw e;}finally{c.release();}
}
function oauthError(res,msg){clearOAuthCookie(res);return res.redirect(OAUTH_FRONTEND+"?error="+encodeURIComponent(msg));}
for(const provider of ["google","facebook"]){
 app.get("/api/v1/auth/"+provider,(req,res)=>{if(!oauthReady(provider))return res.status(503).send("This sign-in option is not configured yet.");try{const s=makeOAuthState(provider);setOAuthCookie(res,s.token);return res.redirect(oauthUrl(provider,s.token));}catch{return res.status(503).send("Authentication is not configured.");}});
 app.get("/api/v1/auth/"+provider+"/callback",requireDatabase,async(req,res)=>{try{
  if(req.query.error)return oauthError(res,"Sign-in was cancelled.");const code=String(req.query.code||""),stateRaw=String(req.query.state||""),cookie=cookieValue(req,OAUTH_COOKIE);
  if(!code||!stateRaw||!cookie||stateRaw!==cookie)return oauthError(res,"Sign-in session expired. Please try again.");
  const state=jwt.verify(stateRaw,requireJwtSecret(),{issuer:"dial-for-help-oauth",audience:"dial-for-help-oauth"});if(state.provider!==provider||!state.nonce)return oauthError(res,"Sign-in verification failed.");
  const profile=await oauthProfile(provider,code);const user=await saveOAuthCustomer(provider,profile);clearOAuthCookie(res);return res.redirect(OAUTH_FRONTEND+"#token="+encodeURIComponent(createToken(user)));
 }catch(e){console.error(provider+" OAuth failed:",e.message);return oauthError(res,e.message||"Sign-in failed.");}});
}
app.get("/api/v1/customer/requests",requireDatabase,authenticate,allowRoles("customer"),async(req,res,next)=>{try{const r=await pool.query("SELECT public_id,request_type,category,city,area,status,quoted_price,appointment_time,created_at FROM guest_requests WHERE customer_user_id=$1 ORDER BY created_at DESC LIMIT 100",[req.auth.userId]);return res.json({requests:r.rows});}catch(e){return next(e);}});

app.use((req, res) => res.status(404).json({ error: "Endpoint not found." }));

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error.message === "Origin is not allowed by CORS") {
    return res.status(403).json({ error: "This website origin is not allowed." });
  }
  console.error("API request failed:", error.message);
  return res.status(error.status || 500).json({
    error: error.status ? error.message : "Something went wrong. Please try again."
  });
});

const port = Number(process.env.PORT) || 10000;

// Start accepting HTTP traffic immediately so Render can detect the open port.
// Database initialization runs in the background and does not block startup.
app.listen(port, "0.0.0.0", () => {
  console.log(`Dial for Help API listening on port ${port}`);
  initializeDatabase().catch((error) => {
    dbReady = false;
    console.error("Database initialization failed:", error.message);
  });
});

process.on("SIGTERM", async () => {
  if (pool) await pool.end();
  process.exit(0);
});
