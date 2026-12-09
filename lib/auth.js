const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');

const USERS_PATH = path.join(__dirname, '..', 'data', 'users.json');
const DEMO_USERNAME = 'demo';
const DEMO_PASSWORD = 'demo1234';

function load() {
  try {
    return JSON.parse(fs.readFileSync(USERS_PATH, 'utf8'));
  } catch {
    return { users: [] };
  }
}

function save(db) {
  fs.mkdirSync(path.dirname(USERS_PATH), { recursive: true });
  fs.writeFileSync(USERS_PATH, JSON.stringify(db, null, 2));
}

function ensureDemoUser() {
  const db = load();
  if (!db.users.some((u) => u.username === DEMO_USERNAME)) {
    db.users.push({
      username: DEMO_USERNAME,
      passwordHash: bcrypt.hashSync(DEMO_PASSWORD, 10),
      createdAt: new Date().toISOString(),
    });
    save(db);
  }
}

function findUser(username) {
  return load().users.find((u) => u.username === username);
}

function createUser(username, password) {
  const db = load();
  if (db.users.some((u) => u.username === username)) {
    return { error: 'Username already taken.' };
  }
  const user = { username, passwordHash: bcrypt.hashSync(password, 10), createdAt: new Date().toISOString() };
  db.users.push(user);
  save(db);
  return { username };
}

function verifyPassword(username, password) {
  const user = findUser(username);
  if (!user) return false;
  return bcrypt.compareSync(password, user.passwordHash);
}

function requireAuth(req, res, next) {
  if (req.session && req.session.username) return next();
  res.status(401).json({ error: 'Not authenticated.' });
}

module.exports = { ensureDemoUser, findUser, createUser, verifyPassword, requireAuth, DEMO_USERNAME, DEMO_PASSWORD };
