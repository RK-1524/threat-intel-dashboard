const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DB_PATH = path.join(__dirname, '..', 'data', 'db.json');

function load() {
  try {
    return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch {
    return { history: [] };
  }
}

function save(db) {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

function addEntry(entry) {
  const db = load();
  const record = {
    id: crypto.randomUUID(),
    timestamp: entry.timestamp || new Date().toISOString(),
    ...entry,
  };
  db.history.unshift(record);
  db.history.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
  db.history = db.history.slice(0, 2000); // cap growth
  save(db);
  return record;
}

function addEntries(entries) {
  const db = load();
  const records = entries.map((entry) => ({
    id: crypto.randomUUID(),
    timestamp: entry.timestamp || new Date().toISOString(),
    ...entry,
  }));
  db.history.push(...records);
  db.history.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
  db.history = db.history.slice(0, 2000);
  save(db);
  return records;
}

function getHistory({ query = '', type = '', severity = '', limit = 200 } = {}) {
  const db = load();
  let rows = db.history;
  if (type) rows = rows.filter((r) => r.type === type);
  if (severity) rows = rows.filter((r) => r.severity === severity);
  if (query) {
    const q = query.toLowerCase();
    rows = rows.filter((r) => r.value.toLowerCase().includes(q));
  }
  return rows.slice(0, limit);
}

function getStats() {
  const db = load();
  const rows = db.history;
  const bySeverity = { safe: 0, suspicious: 0, malicious: 0 };
  const byType = { ip: 0, url: 0, hash: 0 };
  for (const r of rows) {
    if (bySeverity[r.severity] !== undefined) bySeverity[r.severity]++;
    if (byType[r.type] !== undefined) byType[r.type]++;
  }
  const alerts = rows.filter((r) => r.severity === 'malicious').slice(0, 10);

  // scans per day, last 7 days
  const days = [];
  const counts = {};
  for (let i = 6; i >= 0; i--) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const key = d.toISOString().slice(0, 10);
    days.push(key);
    counts[key] = 0;
  }
  for (const r of rows) {
    const key = r.timestamp.slice(0, 10);
    if (counts[key] !== undefined) counts[key]++;
  }

  return {
    total: rows.length,
    bySeverity,
    byType,
    alerts,
    timeline: days.map((d) => ({ date: d, count: counts[d] })),
  };
}

function clearHistory() {
  save({ history: [] });
}

module.exports = { addEntry, addEntries, getHistory, getStats, clearHistory };
