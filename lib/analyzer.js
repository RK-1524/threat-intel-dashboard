const crypto = require('crypto');
const intel = require('./intelSources');

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const HASH_RE = { md5: /^[a-f0-9]{32}$/i, sha1: /^[a-f0-9]{40}$/i, sha256: /^[a-f0-9]{64}$/i };

function severityFromScore(score) {
  if (score >= 70) return 'malicious';
  if (score >= 30) return 'suspicious';
  return 'safe';
}

function isPrivateOrReservedIP(octets) {
  const [a, b] = octets;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 0) return true;
  return false;
}

function ipInCidr(ip, cidr) {
  const [range, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const toInt = (addr) => addr.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(range) & mask);
}

function matchSuspiciousRange(ip) {
  return intel.suspiciousIPRanges.find((r) => ipInCidr(ip, r.cidr));
}

// Deterministic pseudo-reputation score derived from the address itself, used
// only when the indicator has no entry in the local feed and no live API key
// is configured. Keeps results stable across repeated lookups.
function heuristicScore(value) {
  const hash = crypto.createHash('sha256').update(value).digest();
  return hash[0] % 25; // low baseline so unseen indicators default toward "safe"
}

async function queryAbuseIPDB(ip) {
  const key = process.env.ABUSEIPDB_KEY;
  if (!key) return null;
  try {
    const res = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}&maxAgeInDays=90`, {
      headers: { Key: key, Accept: 'application/json' },
    });
    if (!res.ok) return null;
    const json = await res.json();
    const score = json?.data?.abuseConfidenceScore ?? 0;
    return {
      score,
      source: 'AbuseIPDB (live)',
      reason: `Abuse confidence score ${score}% from ${json?.data?.totalReports ?? 0} community reports`,
      reports: json?.data?.totalReports ?? 0,
    };
  } catch {
    return null;
  }
}

async function queryVirusTotalUrl(url) {
  const key = process.env.VT_API_KEY;
  if (!key) return null;
  try {
    const id = Buffer.from(url).toString('base64url');
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${id}`, {
      headers: { 'x-apikey': key },
    });
    if (!res.ok) return null;
    const json = await res.json();
    const stats = json?.data?.attributes?.last_analysis_stats;
    if (!stats) return null;
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const total = Object.values(stats).reduce((a, b) => a + b, 0) || 1;
    const score = Math.round(((malicious * 2 + suspicious) / (total * 2)) * 100);
    return { score, source: 'VirusTotal (live)', reason: `${malicious} engines flagged malicious, ${suspicious} suspicious out of ${total}`, reports: malicious + suspicious };
  } catch {
    return null;
  }
}

async function queryVirusTotalHash(hash) {
  const key = process.env.VT_API_KEY;
  if (!key) return null;
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/files/${hash}`, {
      headers: { 'x-apikey': key },
    });
    if (!res.ok) return null;
    const json = await res.json();
    const stats = json?.data?.attributes?.last_analysis_stats;
    if (!stats) return null;
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const total = Object.values(stats).reduce((a, b) => a + b, 0) || 1;
    const score = Math.round(((malicious * 2 + suspicious) / (total * 2)) * 100);
    return {
      score,
      source: 'VirusTotal (live)',
      reason: `${malicious} AV engines flagged malicious, ${suspicious} suspicious out of ${total}`,
      reports: malicious + suspicious,
      name: json?.data?.attributes?.meaningful_name,
    };
  } catch {
    return null;
  }
}

async function analyzeIP(value) {
  const match = IPV4_RE.exec(value.trim());
  if (!match) return { error: 'Not a valid IPv4 address.' };
  const octets = match.slice(1, 5).map(Number);
  if (octets.some((o) => o > 255)) return { error: 'Not a valid IPv4 address.' };
  const ip = octets.join('.');

  if (isPrivateOrReservedIP(octets)) {
    return {
      score: 0,
      severity: 'safe',
      findings: [{ source: 'RFC 1918/5735', reason: 'Private or reserved address space — not internet-routable', reports: 0 }],
      details: { ip, classification: 'private/reserved' },
    };
  }

  const live = await queryAbuseIPDB(ip);
  if (live) {
    return { score: live.score, severity: severityFromScore(live.score), findings: [live], details: { ip } };
  }

  const known = intel.maliciousIPs.get(ip);
  if (known) {
    return {
      score: 90,
      severity: 'malicious',
      findings: [known],
      details: { ip },
    };
  }

  const rangeHit = matchSuspiciousRange(ip);
  if (rangeHit) {
    const score = 40 + heuristicScore(ip) % 20;
    return {
      score,
      severity: severityFromScore(score),
      findings: [{ source: 'Local heuristic engine', reason: rangeHit.reason, reports: 0 }],
      details: { ip, note: 'Configure ABUSEIPDB_KEY for live reputation data.' },
    };
  }

  const score = heuristicScore(ip);
  return {
    score,
    severity: severityFromScore(score),
    findings: [{ source: 'Local heuristic engine', reason: 'No match in threat feeds; low-confidence passive score', reports: 0 }],
    details: { ip, note: 'Configure ABUSEIPDB_KEY for live reputation data.' },
  };
}

function extractDomain(raw) {
  try {
    const url = raw.includes('://') ? raw : `http://${raw}`;
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

async function analyzeUrl(value) {
  const raw = value.trim();
  const domain = extractDomain(raw);
  if (!domain) return { error: 'Not a valid URL.' };

  const known = intel.maliciousDomains.get(domain);
  if (known) {
    return { score: 95, severity: 'malicious', findings: [known], details: { url: raw, domain } };
  }

  const live = await queryVirusTotalUrl(raw);
  if (live) {
    return { score: live.score, severity: severityFromScore(live.score), findings: [live], details: { url: raw, domain } };
  }

  const findings = [];
  let score = heuristicScore(domain);

  const isIpHost = IPV4_RE.test(domain);
  if (isIpHost) {
    score += 35;
    findings.push({ source: 'Heuristic rule', reason: 'URL host is a raw IP address rather than a domain name', reports: 0 });
  }

  const tldHit = intel.suspiciousTlds.find((tld) => domain.endsWith(tld));
  if (tldHit) {
    score += 20;
    findings.push({ source: 'Heuristic rule', reason: `Domain uses a frequently-abused TLD (${tldHit})`, reports: 0 });
  }

  const keywordHit = intel.suspiciousUrlKeywords.find((kw) => raw.toLowerCase().includes(kw));
  if (keywordHit) {
    score += 20;
    findings.push({ source: 'Heuristic rule', reason: `URL contains phishing-associated keyword "${keywordHit}"`, reports: 0 });
  }

  const subdomainCount = domain.split('.').length - 2;
  if (subdomainCount >= 3) {
    score += 15;
    findings.push({ source: 'Heuristic rule', reason: `Excessive subdomain nesting (${subdomainCount} levels) often used to obscure the real host`, reports: 0 });
  }

  if (intel.urlShortenerDomains.has(domain)) {
    score += 10;
    findings.push({ source: 'Heuristic rule', reason: 'URL shortener — destination cannot be verified without expansion', reports: 0 });
  }

  if (findings.length === 0) {
    findings.push({ source: 'Local heuristic engine', reason: 'No match in threat feeds; no suspicious patterns detected', reports: 0 });
  }

  score = Math.min(score, 100);
  return { score, severity: severityFromScore(score), findings, details: { url: raw, domain, note: live ? undefined : 'Configure VT_API_KEY for live VirusTotal data.' } };
}

function detectHashType(value) {
  if (HASH_RE.md5.test(value)) return 'md5';
  if (HASH_RE.sha1.test(value)) return 'sha1';
  if (HASH_RE.sha256.test(value)) return 'sha256';
  return null;
}

async function analyzeHash(value) {
  const hash = value.trim().toLowerCase();
  const type = detectHashType(hash);
  if (!type) return { error: 'Not a valid MD5, SHA-1, or SHA-256 hash.' };

  const known = intel.maliciousHashes.get(hash);
  if (known) {
    return {
      score: 98,
      severity: 'malicious',
      findings: [{ ...known, reports: known.reports ?? 1 }],
      details: { hash, type, malwareName: known.name },
    };
  }

  const live = await queryVirusTotalHash(hash);
  if (live) {
    return { score: live.score, severity: severityFromScore(live.score), findings: [live], details: { hash, type, malwareName: live.name } };
  }

  const score = Math.max(heuristicScore(hash) - 10, 0);
  return {
    score,
    severity: severityFromScore(score),
    findings: [{ source: 'Local heuristic engine', reason: 'No match in known-malware signature database', reports: 0 }],
    details: { hash, type, note: 'Configure VT_API_KEY for live VirusTotal file reports.' },
  };
}

async function analyze(type, value) {
  if (typeof value !== 'string' || !value.trim()) return { error: 'Indicator value is required.' };
  if (type === 'ip') return analyzeIP(value);
  if (type === 'url') return analyzeUrl(value);
  if (type === 'hash') return analyzeHash(value);
  return { error: 'Unknown indicator type.' };
}

module.exports = { analyze };
