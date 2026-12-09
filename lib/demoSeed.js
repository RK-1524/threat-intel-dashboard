// Generates realistic-looking scan history for demo purposes. Every entry is
// run through the real analyzer (lib/analyzer.js) — nothing here fabricates a
// severity or score. Only the timestamp is backdated, so the dashboard looks
// like a system that's been in use for a week instead of an empty one.

const { analyze } = require('./analyzer');

const DEMO_INDICATORS = [
  { type: 'ip', value: '185.220.101.45' },
  { type: 'ip', value: '45.155.205.233' },
  { type: 'ip', value: '194.26.29.156' },
  { type: 'ip', value: '91.243.59.48' },
  { type: 'ip', value: '5.188.206.18' },
  { type: 'ip', value: '203.0.113.17' },     // suspicious range
  { type: 'ip', value: '198.51.100.42' },    // suspicious range
  { type: 'ip', value: '8.8.8.8' },          // safe (Google DNS)
  { type: 'ip', value: '1.1.1.1' },          // safe (Cloudflare DNS)
  { type: 'ip', value: '172.217.14.206' },   // safe
  { type: 'url', value: 'http://secure-paypal-verify.com/login' },
  { type: 'url', value: 'http://update-windows-security.net/patch' },
  { type: 'url', value: 'http://free-robux-generator.xyz/claim' },
  { type: 'url', value: 'http://bit-ly-login-verify.tk/account' },
  { type: 'url', value: 'http://totally-legit-offer.xyz/free-gift' },
  { type: 'url', value: 'https://github.com/anthropics' },
  { type: 'url', value: 'https://wikipedia.org/wiki/Computer_security' },
  { type: 'hash', value: '44d88612fea8a8f36de82e1278abb02f' },
  { type: 'hash', value: '3395856ce81f2b7382dee72602f798b642f14140' },
  { type: 'hash', value: 'e2d4d2e6f4d0b4b1c8f2b9e6a4d3c1f0' },
  { type: 'hash', value: 'd41d8cd98f00b204e9800998ecf8427e' }, // empty-file md5, benign
];

function randomTimeInLastDays(days) {
  const now = Date.now();
  const past = now - days * 24 * 60 * 60 * 1000;
  return new Date(past + Math.random() * (now - past));
}

async function buildDemoEntries() {
  const entries = [];
  for (const indicator of DEMO_INDICATORS) {
    const result = await analyze(indicator.type, indicator.value);
    if (result.error) continue;
    entries.push({
      type: indicator.type,
      value: indicator.value,
      score: result.score,
      severity: result.severity,
      findings: result.findings,
      details: result.details,
      timestamp: randomTimeInLastDays(6).toISOString(),
    });
  }
  return entries;
}

module.exports = { buildDemoEntries };
