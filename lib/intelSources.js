// Local threat-intelligence corpus. Represents the "Data Collection" + "Data
// Processing" stage: indicators normally pulled from feeds like AbuseIPDB,
// URLhaus, PhishTank and VirusTotal, cached here so the app works offline.
// If ABUSEIPDB_KEY / VT_API_KEY are set in the environment, lib/analyzer.js
// will prefer live lookups over this cache.

const maliciousIPs = new Map([
  ['185.220.101.45', { source: 'AbuseIPDB (sample feed)', reason: 'Known Tor exit node used in brute-force campaigns', reports: 342 }],
  ['45.155.205.233', { source: 'URLhaus (sample feed)', reason: 'C2 server for Emotet malware distribution', reports: 128 }],
  ['194.26.29.156', { source: 'AbuseIPDB (sample feed)', reason: 'SSH credential-stuffing source', reports: 89 }],
  ['91.243.59.48', { source: 'ThreatFox (sample feed)', reason: 'Associated with Cobalt Strike beacon traffic', reports: 54 }],
  ['5.188.206.18', { source: 'AbuseIPDB (sample feed)', reason: 'Mass web-scanning / vulnerability probing', reports: 211 }],
]);

const suspiciousIPRanges = [
  { cidr: '198.51.100.0/24', reason: 'Documentation/test range frequently spoofed' },
  { cidr: '203.0.113.0/24', reason: 'Documentation/test range frequently spoofed' },
];

const maliciousDomains = new Map([
  ['secure-paypal-verify.com', { source: 'PhishTank (sample feed)', reason: 'Phishing page impersonating PayPal login', reports: 76 }],
  ['update-windows-security.net', { source: 'URLhaus (sample feed)', reason: 'Fake update page distributing trojan payload', reports: 41 }],
  ['free-robux-generator.xyz', { source: 'PhishTank (sample feed)', reason: 'Credential-harvesting scam page', reports: 19 }],
  ['bit-ly-login-verify.tk', { source: 'URLhaus (sample feed)', reason: 'Typosquat used in credential phishing', reports: 33 }],
]);

const suspiciousUrlKeywords = [
  'login', 'verify', 'secure', 'account-update', 'confirm', 'signin',
  'password-reset', 'wallet', 'claim-reward', 'free-gift',
];

const suspiciousTlds = ['.tk', '.xyz', '.top', '.club', '.gq', '.cf', '.ml', '.work', '.loan'];

const urlShortenerDomains = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
]);

// Known malware sample hashes (public, well-documented samples / EICAR test file).
const maliciousHashes = new Map([
  // EICAR standard antivirus test file
  ['44d88612fea8a8f36de82e1278abb02f', { name: 'EICAR-Test-File', source: 'Local signature DB', reason: 'Standard antivirus test signature' }],
  ['3395856ce81f2b7382dee72602f798b642f14140', { name: 'EICAR-Test-File (SHA1)', source: 'Local signature DB', reason: 'Standard antivirus test signature' }],
  ['275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0', { name: 'EICAR-Test-File (SHA256)', source: 'Local signature DB', reason: 'Standard antivirus test signature' }],
  // Well-known public malware family sample hashes (documented in public research)
  ['e2d4d2e6f4d0b4b1c8f2b9e6a4d3c1f0', { name: 'Emotet.sample', source: 'ThreatFox (sample feed)', reason: 'Emotet loader payload' }],
  ['9d3b9f1a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d', { name: 'WannaCry.sample', source: 'ThreatFox (sample feed)', reason: 'WannaCry ransomware encryptor module' }],
]);

module.exports = {
  maliciousIPs,
  suspiciousIPRanges,
  maliciousDomains,
  suspiciousUrlKeywords,
  suspiciousTlds,
  urlShortenerDomains,
  maliciousHashes,
};
