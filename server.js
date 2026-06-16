const express = require("express");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

const SECRET = "7edge-demo-secret";

// ── In-memory data (no DB needed) ─────────────────────────────────────────────
const users = [
  { id: 1, name: "Roopesh Yadhav", email: "roopesh@7edge.com",  role: "admin",  password: "admin123" },
  { id: 2, name: "Alice Kumar",    email: "alice@7edge.com",     role: "viewer", password: "alice123" },
  { id: 3, name: "Bob Raj",        email: "bob@7edge.com",       role: "viewer", password: "bob123"   },
];

// ── Middleware: verify JWT ─────────────────────────────────────────────────────
function auth(req, res, next) {
  const header = req.headers["authorization"];
  if (!header) return res.status(401).json({ error: "No token provided" });

  const token = header.replace("Bearer ", "");
  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
}

// ── Route 1: Login ─────────────────────────────────────────────────────────────
// POST /auth/login  { "email": "roopesh@7edge.com", "password": "admin123" }
app.post("/auth/login", (req, res) => {
  const { email, password } = req.body;

  if (!email || !password)
    return res.status(400).json({ error: "email and password are required" });

  const user = users.find(u => u.email === email && u.password === password);
  if (!user)
    return res.status(401).json({ error: "Invalid credentials" });

  const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, SECRET, { expiresIn: "1h" });

  res.status(200).json({
    message: "Login successful",
    token,
    user: { id: user.id, name: user.name, email: user.email, role: user.role },
  });
});

// ── Route 2: Get all users (protected, admin only) ────────────────────────────
// GET /users   Authorization: Bearer {{token}}
app.get("/users", auth, (req, res) => {
  if (req.user.role !== "admin")
    return res.status(403).json({ error: "Admin access required" });

  const safeUsers = users.map(({ password, ...u }) => u);
  res.status(200).json({ count: safeUsers.length, users: safeUsers });
});

// ── Route 3: Get own profile (any authenticated user) ─────────────────────────
// GET /profile   Authorization: Bearer {{token}}
app.get("/profile", auth, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: "User not found" });

  const { password, ...profile } = user;
  res.status(200).json({ profile, tokenExpiresIn: "1h" });
});

// ── Route 4: Logout (demo — just acknowledge, JWT is stateless) ───────────────
// POST /auth/logout   Authorization: Bearer {{token}}
app.post("/auth/logout", auth, (req, res) => {
  res.status(200).json({ message: "Logged out successfully", note: "Discard the token on the client side" });
});

// ── Route 5: Health check (no auth) ───────────────────────────────────────────
app.get("/health", (req, res) => {
  res.status(200).json({ status: "ok", app: "7EDGE API Demo", timestamp: new Date().toISOString() });
});

// ── Start ──────────────────────────────────────────────────────────────────────
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`\n🚀  7EDGE API Demo running at http://localhost:${PORT}`);
  console.log("\nEndpoints:");
  console.log("  GET  /health          → no auth needed");
  console.log("  POST /auth/login      → returns JWT token");
  console.log("  GET  /users           → admin only");
  console.log("  GET  /profile         → any logged-in user");
  console.log("  POST /auth/logout     → authenticated");
  console.log("\nTest credentials:");
  console.log("  roopesh@7edge.com / admin123  (admin)");
  console.log("  alice@7edge.com   / alice123  (viewer)");
  console.log("  bob@7edge.com     / bob123    (viewer)\n");
});
