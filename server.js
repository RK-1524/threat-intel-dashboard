const express = require('express');
const session = require('express-session');
const path = require('path');
const { analyze } = require('./lib/analyzer');
const store = require('./lib/store');
const auth = require('./lib/auth');
const { buildDemoEntries } = require('./lib/demoSeed');

auth.ensureDemoUser();

const app = express();
const PORT = process.env.PORT || 4000;

app.use(express.json());
app.use(
  session({
    secret: process.env.SESSION_SECRET || 'threat-intel-dashboard-dev-secret',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 1000 * 60 * 60 * 8 }, // 8 hours
  })
);

// ---- Auth routes (public) ----
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password are required.' });
  if (!auth.verifyPassword(username, password)) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }
  req.session.username = username;
  res.json({ username });
});

app.post('/api/auth/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password || password.length < 6) {
    return res.status(400).json({ error: 'Username and a password of at least 6 characters are required.' });
  }
  const result = auth.createUser(username.trim(), password);
  if (result.error) return res.status(409).json(result);
  req.session.username = result.username;
  res.json(result);
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/auth/me', (req, res) => {
  if (req.session && req.session.username) return res.json({ username: req.session.username });
  res.status(401).json({ error: 'Not authenticated.' });
});

// ---- Protected API routes ----
app.post('/api/analyze', auth.requireAuth, async (req, res) => {
  const { type, value } = req.body || {};
  if (!['ip', 'url', 'hash'].includes(type)) {
    return res.status(400).json({ error: 'type must be one of ip, url, hash' });
  }
  const result = await analyze(type, value);
  if (result.error) return res.status(400).json(result);

  const record = store.addEntry({
    type,
    value: value.trim(),
    score: result.score,
    severity: result.severity,
    findings: result.findings,
    details: result.details,
    analyst: req.session.username,
  });

  res.json(record);
});

app.get('/api/history', auth.requireAuth, (req, res) => {
  const { query, type, severity, limit } = req.query;
  res.json(store.getHistory({ query, type, severity, limit: limit ? Number(limit) : undefined }));
});

app.delete('/api/history', auth.requireAuth, (req, res) => {
  store.clearHistory();
  res.json({ ok: true });
});

app.get('/api/stats', auth.requireAuth, (req, res) => {
  res.json(store.getStats());
});

app.post('/api/demo/seed', auth.requireAuth, async (req, res) => {
  const entries = await buildDemoEntries();
  const records = store.addEntries(entries.map((e) => ({ ...e, analyst: req.session.username })));
  res.json({ added: records.length });
});

app.use(express.static(path.join(__dirname, 'public')));

app.listen(PORT, () => {
  console.log(`Threat Intel Dashboard running at http://localhost:${PORT}`);
  console.log(`  Demo login -> username: ${auth.DEMO_USERNAME}  password: ${auth.DEMO_PASSWORD}`);
  if (!process.env.ABUSEIPDB_KEY) console.log('  (ABUSEIPDB_KEY not set — IP lookups use local feed + heuristics)');
  if (!process.env.VT_API_KEY) console.log('  (VT_API_KEY not set — URL/hash lookups use local feed + heuristics)');
});
