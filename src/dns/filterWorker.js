'use strict';

const fs = require('fs');
const { parentPort, workerData } = require('worker_threads');

const DOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function normalizeDomain(input) {
  if (!input || typeof input !== 'string') return null;
  let d = input.trim().toLowerCase();
  // Strip protocol / path if user pasted a URL
  d = d.replace(/^https?:\/\//, '');
  d = d.split(/[/?#]/)[0];
  // Strip port
  d = d.split(':')[0];
  // Strip leading wildcards / dots and trailing dot
  d = d.replace(/^\*\./, '').replace(/^\.+/, '').replace(/\.+$/, '');
  if (!d || d.length > 253) return null;
  if (d === 'localhost' || d.endsWith('.local')) {
    return /^[a-z0-9.-]+$/.test(d) ? d : null;
  }
  if (!DOMAIN_REGEX.test(d)) return null;
  return d;
}

/**
 * Parse a blocklist text in any common format:
 * - Hosts file: "0.0.0.0 ads.example.com" / "127.0.0.1 tracker.net"
 * - Plain domain list / wildcard list: "ads.example.com" / "*.ads.example.com"
 * - AdGuard / ABP DNS syntax: "||ads.example.com^" and "@@||allowed.example.com^"
 */
function parseBlocklistContent(content) {
  const blocked = new Set();
  const exceptions = new Set();

  if (!content || typeof content !== 'string') {
    return { blocked, exceptions };
  }

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim();
    if (!line) continue;

    // Skip comments & cosmetic/element hiding rules
    const first = line[0];
    if (first === '#' || first === '!' || first === '[' || first === '/') continue;
    if (line.includes('##') || line.includes('#@#') || line.includes('#?#')) continue;

    // Strip inline comments
    const hashIdx = line.indexOf('#');
    if (hashIdx !== -1) {
      line = line.slice(0, hashIdx).trim();
      if (!line) continue;
    }

    // AdGuard / ABP exception rule: @@||domain^
    if (line.startsWith('@@||')) {
      const rest = line.slice(4);
      const caretIdx = rest.indexOf('^');
      if (caretIdx !== -1) {
        const domainPart = rest.slice(0, caretIdx);
        const modPart = rest.slice(caretIdx + 1);
        if (!domainPart.includes('/') && !domainPart.includes('*') && (!modPart || modPart === '$important' || modPart === '$all')) {
          const dom = normalizeDomain(domainPart);
          if (dom) exceptions.add(dom);
        }
      }
      continue;
    }

    // AdGuard / ABP block rule: ||domain^
    if (line.startsWith('||')) {
      const rest = line.slice(2);
      const caretIdx = rest.indexOf('^');
      if (caretIdx !== -1) {
        const domainPart = rest.slice(0, caretIdx);
        const modPart = rest.slice(caretIdx + 1);
        // Only take pure domain rules without paths or complex modifiers
        if (
          !domainPart.includes('/') &&
          !domainPart.includes('*') &&
          (!modPart || modPart === '$important' || modPart === '$all' || modPart === '$document')
        ) {
          const dom = normalizeDomain(domainPart);
          if (dom) blocked.add(dom);
        }
      }
      continue;
    }

    // Skip other ABP rules containing $, /, *, @
    if (line.includes('$') || line.includes('/') || line.includes('@')) continue;

    // Hosts file format: "0.0.0.0 example.com" or "127.0.0.1 example.com"
    const parts = line.split(/\s+/);
    let candidate = null;
    if (parts.length >= 2 && (parts[0] === '0.0.0.0' || parts[0] === '127.0.0.1' || parts[0] === '::' || parts[0] === '::1')) {
      candidate = parts[1];
    } else if (parts.length === 1) {
      candidate = parts[0];
    }

    if (!candidate) continue;
    if (
      candidate === 'localhost' ||
      candidate === 'localhost.localdomain' ||
      candidate === 'broadcasthost' ||
      candidate === 'ip6-localhost' ||
      candidate === 'ip6-loopback' ||
      candidate === '0.0.0.0'
    ) {
      continue;
    }

    const dom = normalizeDomain(candidate);
    if (dom) blocked.add(dom);
  }

  return { blocked, exceptions };
}

/**
 * Remove redundant subdomains when an ancestor domain is already present in `set`,
 * unless an exception covers a descendant between them.
 * Reduces RAM footprint by 25-40% on large blocklists (100k-300k+ entries).
 */
function pruneRedundantSubdomains(set, exceptionSet) {
  let pruned = 0;
  for (const domain of set) {
    let idx = domain.indexOf('.');
    let hasBlockedParent = false;
    while (idx !== -1) {
      const parent = domain.slice(idx + 1);
      if (!parent.includes('.')) break;
      if (exceptionSet && exceptionSet.has(parent)) {
        // Stop pruning if an intermediate exception exists
        hasBlockedParent = false;
        break;
      }
      if (set.has(parent)) {
        hasBlockedParent = true;
        break;
      }
      idx = domain.indexOf('.', idx + 1);
    }
    if (hasBlockedParent && (!exceptionSet || !exceptionSet.has(domain))) {
      set.delete(domain);
      pruned++;
    }
  }
  return pruned;
}

function runWorker() {
  const { defaultBlocklistText, defaultBlocklistPath, sources, customBlacklist, customWhitelist } = workerData;

  const builtinBlocked = new Set();
  const listBlocked = new Set();
  const phishingBlocked = new Set();
  const listExceptions = new Set();
  const sourceCounts = {};

  try {
    let text = defaultBlocklistText;
    if (!text && defaultBlocklistPath && fs.existsSync(defaultBlocklistPath)) {
      text = fs.readFileSync(defaultBlocklistPath, 'utf8');
    }
    if (text) {
      const { blocked } = parseBlocklistContent(text);
      for (const d of blocked) builtinBlocked.add(d);
    }
  } catch {
    // ignore
  }

  for (const src of sources || []) {
    if (!src.enabled || !src.cachePath || !fs.existsSync(src.cachePath)) continue;
    try {
      const text = fs.readFileSync(src.cachePath, 'utf8');
      const { blocked, exceptions } = parseBlocklistContent(text);
      sourceCounts[src.id] = blocked.size;
      if (src.category === 'phishing') {
        for (const d of blocked) phishingBlocked.add(d);
      } else {
        for (const d of blocked) listBlocked.add(d);
      }
      for (const d of exceptions) listExceptions.add(d);
    } catch {
      // ignore corrupted cache
    }
  }

  // Prune redundant subdomains inside large lists to save RAM
  const prunedList = pruneRedundantSubdomains(listBlocked, listExceptions);
  const prunedPhishing = pruneRedundantSubdomains(phishingBlocked, listExceptions);
  const prunedBuiltin = pruneRedundantSubdomains(builtinBlocked, listExceptions);

  const blackSet = new Set();
  for (const raw of customBlacklist || []) {
    const d = normalizeDomain(raw);
    if (d) blackSet.add(d);
  }
  const whiteSet = new Set();
  for (const raw of customWhitelist || []) {
    const d = normalizeDomain(raw);
    if (d) whiteSet.add(d);
  }

  parentPort.postMessage({
    builtinBlocked: Array.from(builtinBlocked),
    listBlocked: Array.from(listBlocked),
    phishingBlocked: Array.from(phishingBlocked),
    listExceptions: Array.from(listExceptions),
    customBlacklist: Array.from(blackSet),
    customWhitelist: Array.from(whiteSet),
    sourceCounts,
    prunedCount: prunedList + prunedPhishing + prunedBuiltin,
  });
}

if (parentPort) {
  runWorker();
}

module.exports = {
  normalizeDomain,
  parseBlocklistContent,
  pruneRedundantSubdomains,
};
