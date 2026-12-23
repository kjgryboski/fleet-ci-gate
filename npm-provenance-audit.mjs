#!/usr/bin/env node
/**
 * Lockfile-Native Cryptographic ECDSA + SLSA Provenance Verifier for npm & pnpm.
 * Zero external npm dependencies (Node 24+ built-ins only).
 *
 * Reads `origin/main` lockfiles directly via `git -C <repo-root> ls-tree`
 * and `git show origin/main:<path>` (never requires local node_modules).
 *
 * Verifies:
 *   1. Tarball host & path identity (`registry.npmjs.org` / `registry.yarnpkg.com`, matching pkg & version)
 *   2. Integrity presence & match: lockfile integrity === npm registry dist.integrity (fail-closed if missing)
 *   3. Cryptographic ECDSA signature verification against official npm registry keys
 *      (https://registry.npmjs.org/-/npm/v1/keys), payload `${name}@${version}:${integrity}`,
 *      with historical expiry validation against package publish timestamp (`publishedAt <= key.expires`)
 *   4. SLSA provenance advertisement (`dist.attestations.provenance.predicateType` presence)
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

export const NPM_REGISTRY_BASE = 'https://registry.npmjs.org';
export const NPM_KEYS_URL = `${NPM_REGISTRY_BASE}/-/npm/v1/keys`;
export const DEFAULT_MAX_CONCURRENCY = 12;
export const DEFAULT_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_RETRY_DELAY_MS = 250;
export const CACHE_TTL_DAYS = 14;
export const CACHE_TTL_MS = CACHE_TTL_DAYS * 24 * 60 * 60 * 1000;
export const KEYS_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
export const SLSA_DISCLOSURE_NOTE =
  'registry dist.attestations.provenance presence; bundle verification not yet performed';

export const ALLOWED_NPM_REGISTRY_HOSTS = Object.freeze(new Set(['registry.npmjs.org', 'registry.yarnpkg.com']));

const FALLBACK_ALL_REPOS = Object.freeze([]);

const IGNORED_PATH_SEGMENTS = Object.freeze(
  new Set([
    'fixture',
    'fixtures',
    'testdata',
    '__tests__',
    'test',
    'tests',
    'mock',
    'mocks',
    '__mocks__',
    'vendor',
    'node_modules',
  ]),
);

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_CACHE_PATH = path.join(SCRIPT_DIR, '.npm-provenance-cache.json');
export const DEFAULT_TIMES_CACHE_PATH = path.join(SCRIPT_DIR, '.npm-times-cache.json');
export const DEFAULT_SWARM_DIR = process.env.REPOS_ROOT || process.cwd();

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function isIgnoredPath(relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/').toLowerCase().replace(/^\/+/, '');
  const segs = norm.split('/').filter(Boolean);
  if (segs.some((seg) => IGNORED_PATH_SEGMENTS.has(seg))) return true;
  if (norm.startsWith('docs/agent-runs/') || norm.includes('/docs/agent-runs/')) return true;
  return false;
}

function isLocalWorkspaceSpecifier(val) {
  const s = String(val || '').trim().toLowerCase();
  if (!s) return false;
  return s.startsWith('file:') || s.startsWith('link:') || s.startsWith('workspace:') || s.startsWith('portal:');
}

const STRICT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const GITHUB_SHORTHAND_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#.+)?$/;

function isRemoteNonRegistrySpecifier(val) {
  const s = String(val || '').trim().toLowerCase();
  if (!s) return false;
  return (
    s.startsWith('http://') ||
    s.startsWith('https://') ||
    s.startsWith('ssh://') ||
    s.startsWith('git+') ||
    s.startsWith('git://') ||
    s.startsWith('git@') ||
    s.startsWith('github:') ||
    s.startsWith('gitlab:') ||
    s.startsWith('bitbucket:') ||
    s.startsWith('gist:') ||
    GITHUB_SHORTHAND_RE.test(s)
  );
}

const PINNED_FIRST_PARTY_GIT_URL_RE =
  /^(?:git\+ssh:\/\/git@github\.com\/|git\+https:\/\/github\.com\/|https:\/\/github\.com\/|github:)kjgryboski\/[A-Za-z0-9._-]+(?:\.git)?#[0-9a-f]{40}$/;
const FIRST_PARTY_GIT_REPO_RE =
  /^(?:git\+ssh:\/\/git@github\.com\/|git\+https:\/\/github\.com\/|https:\/\/github\.com\/|git@github\.com:)kjgryboski\/[A-Za-z0-9._-]+(?:\.git)?$/;
const SHA40_RE = /^[0-9a-f]{40}$/;

/**
 * Return true ONLY for immutable 40-char commit-pinned first-party `kjgryboski/*` GitHub packages
 * (e.g. `@example/internal-core`). Unpinned branches/tags or third-party GitHub orgs still fail closed.
 */
export function isPinnedFirstPartyGitDep(tarballOrVersion, gitRepo = '', gitCommit = '') {
  const raw = String(tarballOrVersion || '').trim();
  if (raw && PINNED_FIRST_PARTY_GIT_URL_RE.test(raw)) {
    return true;
  }
  const repo = String(gitRepo || '').trim();
  const commit = String(gitCommit || '').trim();
  if (repo && commit && FIRST_PARTY_GIT_REPO_RE.test(repo) && SHA40_RE.test(commit)) {
    return true;
  }
  return false;
}

/**
 * Strictly verify that a tarball URL is HTTPS on an allowed public npm registry host
 * and that its path matches `/<expectedName>/-/<unscoped>-<expectedVersion>.tgz`.
 */
export function verifyTarballIdentity(rawUrl, expectedName, expectedVersion) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { ok: true, reason: null };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) return { ok: true, reason: null };

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: `invalid_tarball_url:${trimmed}` };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, reason: `non_https_tarball:${trimmed}` };
  }
  if (parsed.username || parsed.password || parsed.port || parsed.search || parsed.hash) {
    return { ok: false, reason: `unexpected_tarball_url_components:${trimmed}` };
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_NPM_REGISTRY_HOSTS.has(host)) {
    return { ok: false, reason: `untrusted_registry_host:${host}` };
  }
  if (!expectedName || !expectedVersion) {
    return { ok: false, reason: 'missing_expected_name_or_version' };
  }
  const parts = parsed.pathname.split('/-/');
  if (parts.length !== 2) {
    return { ok: false, reason: `unexpected_tarball_path:${parsed.pathname}` };
  }
  let decodedPkg;
  let decodedFile;
  try {
    decodedPkg = decodeURIComponent(parts[0].replace(/^\/+/, ''));
    decodedFile = decodeURIComponent(parts[1]);
  } catch {
    return { ok: false, reason: `malformed_tarball_url_encoding:${parsed.pathname}` };
  }
  if (decodedPkg !== expectedName) {
    return { ok: false, reason: `tarball_package_mismatch:expected=${expectedName},got=${decodedPkg}` };
  }
  const unscoped = expectedName.startsWith('@')
    ? expectedName.slice(expectedName.indexOf('/') + 1)
    : expectedName;
  const expectedFile = `${unscoped}-${expectedVersion}.tgz`;
  if (decodedFile !== expectedFile) {
    return { ok: false, reason: `tarball_version_mismatch:expected=${expectedFile},got=${decodedFile}` };
  }
  return { ok: true, reason: null };
}

/**
 * Encode an npm package name for registry URL paths.
 * Scoped packages `@scope/pkg` become `@scope%2Fpkg` (matching npm registry expectations).
 */
export function encodeNpmPackagePath(name) {
  const s = String(name || '').trim();
  if (s.startsWith('@')) {
    return `@${encodeURIComponent(s.slice(1))}`;
  }
  return encodeURIComponent(s);
}

/**
 * Wrap a base64-encoded DER SPKI public key as PEM for `node:crypto`.
 */
export function spkiBase64ToPem(base64Key) {
  const clean = String(base64Key || '').replace(/\s+/g, '');
  if (!clean) {
    throw new Error('Empty SPKI base64 key');
  }
  const lines = clean.match(/.{1,64}/g) || [clean];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`;
}

/**
 * Canonical npm registry signature payload per npm RFC 0046 / `pacote`:
 * `${name}@${version}:${integrity}` (UTF-8).
 */
export function canonicalNpmSignaturePayload(name, version, integrity) {
  return `${name}@${version}:${integrity}`;
}

/**
 * Pure helper: verify npm registry ECDSA signature(s) cryptographically via `node:crypto`.
 *
 * Expired-key semantics (fail-closed):
 *   - Active key (`expires === null` or `expires > nowMs`): `status: 'verified'`, `key_status: 'active'`.
 *   - Expired key (`expires <= nowMs`):
 *       * If `publishedAtIso` is valid AND `publishedAt <= expires`:
 *         `status: 'verified'`, `key_status: 'valid_historical'`.
 *       * If `publishedAtIso` is valid AND `publishedAt > expires`:
 *         rejected (`status: 'invalid'`, `key_status: 'expired_post_expiry'`, `reason: 'expired_key_post_expiry'`).
 *       * If `publishedAtIso` is absent/unparseable:
 *         rejected (`status: 'invalid'`, `key_status: 'expired_missing_publish_time'`, `reason: 'expired_key_missing_publish_time'`).
 */
export function verifyNpmSignature(arg0, ...rest) {
  let name;
  let version;
  let integrity;
  let signatures;
  let keys;
  let nowMs;
  let publishedAtIso;

  if (isPlainObject(arg0) && rest.length === 0) {
    ({ name, version, integrity, signatures, keys, nowMs = Date.now(), publishedAtIso = null } = arg0);
  } else {
    [name, version, integrity, signatures, keys] = [arg0, ...rest];
    const opts = rest[4];
    nowMs = isPlainObject(opts) && opts.nowMs !== undefined ? opts.nowMs : Date.now();
    publishedAtIso = isPlainObject(opts) && opts.publishedAtIso !== undefined ? opts.publishedAtIso : null;
  }

  if (!Array.isArray(signatures) || signatures.length === 0) {
    return {
      status: 'missing',
      keyid: null,
      key_status: null,
      key_expires: null,
      published_at: publishedAtIso || null,
      checked_signatures: 0,
      reason: 'no_dist_signatures',
    };
  }

  if (!name || !version || !integrity) {
    return {
      status: 'invalid',
      keyid: null,
      key_status: null,
      key_expires: null,
      published_at: publishedAtIso || null,
      checked_signatures: 0,
      reason: 'missing_signature_payload_fields',
    };
  }

  const keyMap = new Map();
  if (keys instanceof Map) {
    for (const [k, v] of keys.entries()) keyMap.set(k, v);
  } else if (Array.isArray(keys)) {
    for (const k of keys) {
      if (isPlainObject(k) && typeof k.keyid === 'string' && k.keyid) {
        keyMap.set(k.keyid, k);
      }
    }
  }

  const payloadBuf = Buffer.from(canonicalNpmSignaturePayload(name, version, integrity), 'utf8');
  let matchedKnownKey = false;
  let checkedSignatures = 0;
  let lastKnownKeyid = null;
  let unknownKeyid = null;
  let expiredFailure = null;
  let historicalMatch = null;

  for (const sigObj of signatures) {
    if (!isPlainObject(sigObj)) continue;
    const { keyid: rawId, sig: rawEncoded } = sigObj;
    const keyid = typeof rawId === 'string' ? rawId.trim() : '';
    const encodedB64 = typeof rawEncoded === 'string' ? rawEncoded.trim() : '';
    if (!keyid || !encodedB64) continue;

    const keyRec = keyMap.get(keyid);
    if (!keyRec) {
      if (!unknownKeyid) unknownKeyid = keyid;
      continue;
    }

    matchedKnownKey = true;
    lastKnownKeyid = keyid;
    checkedSignatures += 1;

    try {
      const pubKey =
        keyRec.publicKeyObj ||
        (typeof keyRec.pem === 'string' ? keyRec.pem : spkiBase64ToPem(keyRec.key));
      const sigBuf = Buffer.from(encodedB64, 'base64');
      if (sigBuf.length === 0) continue;

      const ok = crypto.verify('sha256', payloadBuf, pubKey, sigBuf);
      if (!ok) continue;

      const hasExpiresField = keyRec.expires !== null && keyRec.expires !== undefined;
      const expires = typeof keyRec.expires === 'string' && keyRec.expires.trim() ? keyRec.expires.trim() : null;
      const expiresMs = expires ? Date.parse(expires) : Number.NaN;
      if (hasExpiresField && (!expires || Number.isNaN(expiresMs))) {
        expiredFailure = {
          status: 'invalid',
          keyid,
          key_status: 'malformed_key_expires',
          key_expires: String(keyRec.expires),
          published_at: publishedAtIso || null,
          checked_signatures: checkedSignatures,
          reason: 'malformed_key_expires',
        };
        continue;
      }
      const isExpired = Boolean(expires && !Number.isNaN(expiresMs) && expiresMs <= nowMs);

      if (!isExpired) {
        return {
          status: 'verified',
          keyid,
          key_status: 'active',
          key_expires: expires,
          published_at: publishedAtIso || null,
          checked_signatures: checkedSignatures,
          reason: null,
        };
      }

      // Expired signing key: valid ONLY when package was published on or before key.expires
      const pubMs = typeof publishedAtIso === 'string' && publishedAtIso.trim() ? Date.parse(publishedAtIso) : Number.NaN;
      if (!Number.isNaN(pubMs) && pubMs <= expiresMs) {
        if (!historicalMatch) {
          historicalMatch = {
            status: 'verified',
            keyid,
            key_status: 'valid_historical',
            key_expires: expires,
            published_at: publishedAtIso,
            checked_signatures: checkedSignatures,
            reason: null,
          };
        }
      } else if (!Number.isNaN(pubMs) && pubMs > expiresMs) {
        expiredFailure = {
          status: 'invalid',
          keyid,
          key_status: 'expired_post_expiry',
          key_expires: expires,
          published_at: publishedAtIso,
          checked_signatures: checkedSignatures,
          reason: 'expired_key_post_expiry',
        };
      } else {
        expiredFailure = {
          status: 'invalid',
          keyid,
          key_status: 'expired_missing_publish_time',
          key_expires: expires,
          published_at: null,
          checked_signatures: checkedSignatures,
          reason: 'expired_key_missing_publish_time',
        };
      }
    } catch {
      // Malformed signature or key -> treat as failed verification for this entry
    }
  }

  if (historicalMatch) return historicalMatch;
  if (expiredFailure) return expiredFailure;

  if (matchedKnownKey) {
    return {
      status: 'invalid',
      keyid: lastKnownKeyid,
      key_status: null,
      key_expires: null,
      published_at: publishedAtIso || null,
      checked_signatures: checkedSignatures,
      reason: 'ecdsa_signature_verification_failed',
    };
  }

  return {
    status: 'unknown_key',
    keyid: unknownKeyid,
    key_status: null,
    key_expires: null,
    published_at: publishedAtIso || null,
    checked_signatures: 0,
    reason: unknownKeyid ? `unknown_keyid:${unknownKeyid}` : 'unknown_keyid',
  };
}

/**
 * Pure helper: verify a single package's integrity match, ECDSA signature, and SLSA provenance advertisement.
 * Fail-closed: missing `lockfileIntegrity` or missing `registryIntegrity` always yields `integrity_match: false`.
 */
export function verifyPackageProvenance({
  name,
  version,
  lockfileIntegrity = null,
  registryDist = null,
  keys = [],
  nowMs = Date.now(),
  publishedAtIso = null,
}) {
  const dist = isPlainObject(registryDist) ? registryDist : {};
  const registryIntegrity =
    typeof dist.integrity === 'string' && dist.integrity.trim() ? dist.integrity.trim() : null;
  const normLockIntegrity =
    typeof lockfileIntegrity === 'string' && lockfileIntegrity.trim() ? lockfileIntegrity.trim() : null;
  const signatures = Array.isArray(dist.signatures) ? dist.signatures : [];
  const predicateType =
    typeof dist?.attestations?.provenance?.predicateType === 'string' &&
    dist.attestations.provenance.predicateType.trim()
      ? dist.attestations.provenance.predicateType.trim()
      : null;
  const slsaProvenance = Boolean(predicateType);

  // Fail-closed: both lockfile integrity and registry integrity MUST be present and equal
  const integrityMatch = Boolean(normLockIntegrity && registryIntegrity && normLockIntegrity === registryIntegrity);

  const sigIntegrity = registryIntegrity || normLockIntegrity || '';
  const sigResult = verifyNpmSignature({
    name,
    version,
    integrity: sigIntegrity,
    signatures,
    keys,
    nowMs,
    publishedAtIso,
  });

  const { status: verifyStatus } = sigResult;
  return {
    name,
    version,
    lockfile_integrity: normLockIntegrity,
    registry_integrity: registryIntegrity,
    integrity_match: integrityMatch,
    signature_status: verifyStatus,
    verified_keyid: verifyStatus === 'verified' ? sigResult.keyid : null,
    key_status: sigResult.key_status,
    key_expires: sigResult.key_expires,
    published_at: sigResult.published_at,
    signature_keyid: sigResult.keyid,
    signature_reason: sigResult.reason,
    slsa_provenance: slsaProvenance,
    slsa_attestation_advertised: slsaProvenance,
    predicate_type: predicateType,
  };
}

/**
 * Pure helper: detect SLSA provenance regression when upgrading a package from
 * baseVersion -> headVersion. Returns `{ regressed: boolean, basePredicateType, headPredicateType }`.
 */
export function detectProvenanceRegression(baseDist, headDist) {
  const basePredicate =
    typeof baseDist?.attestations?.provenance?.predicateType === 'string' &&
    baseDist.attestations.provenance.predicateType.trim()
      ? baseDist.attestations.provenance.predicateType.trim()
      : null;
  const headPredicate =
    typeof headDist?.attestations?.provenance?.predicateType === 'string' &&
    headDist.attestations.provenance.predicateType.trim()
      ? headDist.attestations.provenance.predicateType.trim()
      : null;
  return {
    regressed: Boolean(basePredicate && !headPredicate),
    basePredicateType: basePredicate,
    headPredicateType: headPredicate,
  };
}

function resolveEnclosingBundleContext(packagesMap, pkgPath) {
  let curPath = pkgPath;
  let bundledRoot = null;
  let depth = 0;

  while (depth < 32) {
    depth += 1;
    const nmIdx = curPath.lastIndexOf('node_modules/');
    if (nmIdx <= 0) return null;
    const curName = curPath.slice(nmIdx + 'node_modules/'.length).trim();
    if (!curName) return null;
    bundledRoot = curName;

    const parentPath = curPath.slice(0, nmIdx).replace(/\/+$/, '');
    if (!parentPath || !parentPath.includes('node_modules/')) return null;
    const parentMeta = packagesMap[parentPath];
    if (!isPlainObject(parentMeta) || parentMeta.link === true) return null;

    if (parentMeta.inBundle === true || parentMeta.bundled === true) {
      curPath = parentPath;
      continue;
    }

    const parentNmIdx = parentPath.lastIndexOf('node_modules/');
    const parentPathName = parentPath.slice(parentNmIdx + 'node_modules/'.length).trim();
    const parentName =
      typeof parentMeta.name === 'string' && parentMeta.name.trim() ? parentMeta.name.trim() : parentPathName;
    const parentVersion = typeof parentMeta.version === 'string' ? parentMeta.version.trim() : '';
    const parentIntegrity = typeof parentMeta.integrity === 'string' ? parentMeta.integrity.trim() : '';
    const parentResolved = typeof parentMeta.resolved === 'string' ? parentMeta.resolved.trim() : '';
    if (!parentName || !parentVersion || !parentIntegrity) return null;
    if (
      isLocalWorkspaceSpecifier(parentResolved) ||
      isLocalWorkspaceSpecifier(parentVersion) ||
      isPinnedFirstPartyGitDep(parentResolved || parentVersion)
    ) {
      return null;
    }
    const lockBundle = Array.isArray(parentMeta.bundleDependencies)
      ? parentMeta.bundleDependencies
      : Array.isArray(parentMeta.bundledDependencies)
        ? parentMeta.bundledDependencies
        : null;
    if (!lockBundle || !lockBundle.includes(bundledRoot)) {
      return null;
    }
    return {
      parent_name: parentName,
      parent_version: parentVersion,
      bundled_root: bundledRoot,
    };
  }
  return null;
}

function parentRegistryCoversBundle(parentDist, bundledRoot) {
  if (!isPlainObject(parentDist) || !bundledRoot) return false;
  const bd = parentDist.bundle_dependencies;
  if (bd === true) {
    const allowed = Array.isArray(parentDist.bundled_allowed_deps) ? parentDist.bundled_allowed_deps : [];
    return allowed.includes(bundledRoot);
  }
  return Array.isArray(bd) && bd.includes(bundledRoot);
}

/**
 * Pure helper: extract resolved package entries from `package-lock.json` / `npm-shrinkwrap.json` (lockfileVersion 2 & 3).
 * Emits nested `inBundle`/`bundled` entries with their enclosing parent context so `auditRepos()` can verify them
 * against the parent's registry manifest `bundleDependencies` instead of trusting lockfile-controlled flags.
 * Never silently drops entries with untrusted hosts, tampered tarball paths, or missing integrity —
 * marks them with `untrusted_host_reason` and/or `missing_integrity: true`.
 */
export function extractPackageLockEntries(rawJson) {
  const data = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
  if (!isPlainObject(data)) {
    throw new Error('package-lock.json root must be an object');
  }
  const lv = data.lockfileVersion;
  if (lv !== 2 && lv !== 3) {
    throw new Error(`Unsupported package-lock.json lockfileVersion: ${String(lv)}`);
  }
  if (!isPlainObject(data.packages)) {
    throw new Error('package-lock.json missing packages map');
  }

  const seen = new Set();
  const entries = [];

  for (const [pkgPath, meta] of Object.entries(data.packages)) {
    if (!pkgPath || !isPlainObject(meta)) continue;
    if (meta.link === true) continue;

    const nmIdx = pkgPath.lastIndexOf('node_modules/');
    if (nmIdx < 0) continue; // workspace package directory, not an installed package

    const pathName = pkgPath.slice(nmIdx + 'node_modules/'.length).trim();
    const realName = typeof meta.name === 'string' && meta.name.trim() ? meta.name.trim() : pathName;
    const version = typeof meta.version === 'string' ? meta.version.trim() : '';
    const integrity = typeof meta.integrity === 'string' ? meta.integrity.trim() : '';
    const tarball = typeof meta.resolved === 'string' ? meta.resolved.trim() : '';

    if (!realName) continue;

    // Nested bundled entries without resolved/integrity AND with an exact semver version
    // are emitted with `bundled_under` so auditRepos() verifies them against BOTH the parent's
    // lockfile `bundleDependencies` AND the parent's live registry manifest `bundleDependencies`.
    const isNestedNodeModules = /node_modules\/.+\/node_modules\//.test(pkgPath);
    if (
      (meta.inBundle === true || meta.bundled === true) &&
      isNestedNodeModules &&
      !tarball &&
      !integrity &&
      STRICT_SEMVER_RE.test(version)
    ) {
      const bundleCtx = resolveEnclosingBundleContext(data.packages, pkgPath);
      if (bundleCtx) {
        const normalizedVersion = version || 'unknown';
        const dedupeKey = JSON.stringify([
          realName,
          normalizedVersion,
          '',
          '',
          false,
          '',
          `${bundleCtx.parent_name}@${bundleCtx.parent_version}:${bundleCtx.bundled_root}`,
        ]);
        if (!seen.has(dedupeKey)) {
          seen.add(dedupeKey);
          entries.push({
            name: realName,
            version: normalizedVersion,
            integrity: null,
            tarball: null,
            first_party_pinned: false,
            untrusted_host_reason: null,
            missing_integrity: true,
            bundled_under: bundleCtx,
          });
        }
        continue;
      }
    }

    // Only skip as local workspace when NO remote tarball or remote version specifier is present
    const hasRemoteSource =
      (Boolean(tarball) && !isLocalWorkspaceSpecifier(tarball)) || isRemoteNonRegistrySpecifier(version);
    if (!hasRemoteSource && (isLocalWorkspaceSpecifier(version) || isLocalWorkspaceSpecifier(tarball))) {
      continue;
    }

    // When tarball (resolved) is non-empty, ONLY tarball can grant first_party_pinned (never forgeable via version)
    const firstPartyPinned = tarball
      ? isPinnedFirstPartyGitDep(tarball)
      : isPinnedFirstPartyGitDep(version);

    let untrustedHostReason = null;
    if (!firstPartyPinned) {
      if (tarball) {
        const tbCheck = verifyTarballIdentity(tarball, realName, version);
        if (!tbCheck.ok) {
          untrustedHostReason = tbCheck.reason;
        }
      }
      if (!untrustedHostReason && isRemoteNonRegistrySpecifier(version)) {
        untrustedHostReason = `non_registry_version_source:${version}`;
      }
    }

    const missingIntegrity = !firstPartyPinned && !integrity;
    const normalizedVersion = version || (untrustedHostReason || missingIntegrity ? 'unknown' : '');

    const dedupeKey = JSON.stringify([
      realName,
      normalizedVersion,
      integrity,
      tarball,
      firstPartyPinned,
      untrustedHostReason || '',
      '',
    ]);
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    entries.push({
      name: realName,
      version: normalizedVersion,
      integrity: integrity || null,
      tarball: tarball || null,
      first_party_pinned: firstPartyPinned,
      untrusted_host_reason: untrustedHostReason,
      missing_integrity: missingIntegrity,
    });
  }

  entries.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  return entries;
}

function unquoteScalar(raw) {
  const s = String(raw || '').trim();
  if (hasUnterminatedQuote(s)) {
    throw new Error(`pnpm_unterminated_quote:${s.slice(0, 60)}`);
  }
  if (s.length >= 2) {
    if (s.startsWith('"') && s.endsWith('"')) {
      const inner = s.slice(1, -1);
      if (inner.includes('\\')) {
        throw new Error(`pnpm_escaped_scalar_unsupported:${s.slice(0, 60)}`);
      }
      return inner;
    }
    if (s.startsWith("'") && s.endsWith("'")) {
      return s.slice(1, -1).replace(/''/g, "'");
    }
  }
  return s;
}

/**
 * Strip an inline `#` comment while strictly validating that every quoted scalar
 * (handling `''` inside single quotes and `\"`/`\\` inside double quotes) and every
 * flow collection (`{...}`, `[...]`) closes on this same line, with no YAML anchors,
 * aliases, or tags (`&`, `*`, `!`) at scalar token starts.
 */
function stripCommentAndValidateYamlLine(line) {
  let inSingle = false;
  let inDouble = false;
  let expectTokenStart = true;
  let justClosedQuote = false;
  let justClosedFlow = false;
  const flowStack = [];
  let endIdx = line.length;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
          justClosedQuote = true;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        if (i + 1 >= line.length) {
          throw new Error(`pnpm_unterminated_quote:${line.trim().slice(0, 60)}`);
        }
        i += 1;
        continue;
      }
      if (ch === '"') {
        inDouble = false;
        justClosedQuote = true;
      }
      continue;
    }

    if (ch === '#') {
      if (flowStack.length > 0) {
        throw new Error(`pnpm_flow_comment_forbidden:${line.trim().slice(0, 60)}`);
      }
      if (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t') {
        endIdx = i;
        break;
      }
    }

    if (ch === ' ' || ch === '\t') continue;

    if (justClosedFlow) {
      if (ch === ':') {
        throw new Error(`pnpm_flow_key_forbidden:${line.trim().slice(0, 60)}`);
      }
      throw new Error(`pnpm_trailing_tokens_after_flow:${line.trim().slice(0, 60)}`);
    }

    if (justClosedQuote) {
      // After a closed YAML quoted scalar, only structural delimiters may follow on the same line
      if (ch === ':') {
        const next = i + 1 < line.length ? line[i + 1] : '';
        if (next === '' || next === ' ' || next === '\t' || (flowStack.length > 0 && (next === ',' || next === '}' || next === ']'))) {
          justClosedQuote = false;
          expectTokenStart = true;
          continue;
        }
        throw new Error(`pnpm_trailing_tokens_after_quote:${line.trim().slice(0, 60)}`);
      }
      if (flowStack.length > 0 && ch === ',') {
        justClosedQuote = false;
        expectTokenStart = true;
        continue;
      }
      if (flowStack.length > 0 && (ch === '}' || ch === ']')) {
        if (flowStack[flowStack.length - 1] !== ch) {
          throw new Error(`pnpm_unbalanced_flow:${line.trim().slice(0, 60)}`);
        }
        flowStack.pop();
        justClosedQuote = false;
        justClosedFlow = flowStack.length === 0;
        expectTokenStart = false;
        continue;
      }
      throw new Error(`pnpm_trailing_tokens_after_quote:${line.trim().slice(0, 60)}`);
    }

    if (expectTokenStart) {
      if (ch === "'") {
        inSingle = true;
        expectTokenStart = false;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        expectTokenStart = false;
        continue;
      }
      if (ch === '{' || ch === '[') {
        if (flowStack.length > 0) {
          throw new Error(`pnpm_nested_flow_forbidden:${line.trim().slice(0, 60)}`);
        }
        flowStack.push(ch === '{' ? '}' : ']');
        expectTokenStart = true;
        continue;
      }
      if (ch === '-' && (i + 1 === line.length || line[i + 1] === ' ' || line[i + 1] === '\t')) {
        expectTokenStart = true;
        continue;
      }
      if (ch === '?' && (i + 1 === line.length || line[i + 1] === ' ' || line[i + 1] === '\t')) {
        throw new Error(`Unsupported explicit YAML key:${line.trim().slice(0, 60)}`);
      }
      if (
        ch === ':' &&
        (i + 1 === line.length ||
          line[i + 1] === ' ' ||
          line[i + 1] === '\t' ||
          (flowStack.length > 0 && (line[i + 1] === ',' || line[i + 1] === '}' || line[i + 1] === ']')))
      ) {
        throw new Error(`pnpm_explicit_value_forbidden:${line.trim().slice(0, 60)}`);
      }
      if (ch === '%' && i === 0) {
        throw new Error(`pnpm_yaml_directive_forbidden:${line.trim().slice(0, 60)}`);
      }
      if (ch === '&' || ch === '*' || ch === '!') {
        throw new Error(`pnpm_yaml_anchor_alias_tag_forbidden:${ch}:${line.trim().slice(0, 60)}`);
      }
      if (ch === '}' || ch === ']') {
        if (flowStack.length === 0 || flowStack[flowStack.length - 1] !== ch) {
          throw new Error(`pnpm_unbalanced_flow:${line.trim().slice(0, 60)}`);
        }
        flowStack.pop();
        justClosedFlow = flowStack.length === 0;
        expectTokenStart = false;
        continue;
      }
      expectTokenStart = false;
      continue;
    }

    if (flowStack.length > 0) {
      if (ch === "'" || ch === '"') {
        throw new Error(`pnpm_flow_quote_forbidden:${line.trim().slice(0, 60)}`);
      }
      if (ch === '{' || ch === '[') {
        throw new Error(`pnpm_nested_flow_forbidden:${line.trim().slice(0, 60)}`);
      }
      if (ch === ',') {
        expectTokenStart = true;
        continue;
      }
      if (ch === '}' || ch === ']') {
        if (flowStack[flowStack.length - 1] !== ch) {
          throw new Error(`pnpm_unbalanced_flow:${line.trim().slice(0, 60)}`);
        }
        flowStack.pop();
        justClosedFlow = flowStack.length === 0;
        expectTokenStart = false;
        continue;
      }
      if (ch === ':') {
        const next = i + 1 < line.length ? line[i + 1] : '';
        if (next === '' || next === ' ' || next === '\t' || next === ',' || next === '}' || next === ']') {
          expectTokenStart = true;
        }
        continue;
      }
    } else if (ch === ':') {
      const next = i + 1 < line.length ? line[i + 1] : '';
      if (next === '' || next === ' ' || next === '\t') {
        expectTokenStart = true;
      }
    }
  }

  if (inSingle || inDouble) {
    throw new Error(`pnpm_unterminated_quote:${line.trim().slice(0, 60)}`);
  }
  if (flowStack.length > 0) {
    throw new Error(`pnpm_unbalanced_flow:${line.trim().slice(0, 60)}`);
  }
  return line.slice(0, endIdx);
}

function findMappingColon(str) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (inSingle) {
      if (ch === "'") {
        if (str[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'" && (i === 0 || /[\s:,\[{-]/.test(str[i - 1]))) {
      inSingle = true;
    } else if (ch === '"' && (i === 0 || /[\s:,\[{-]/.test(str[i - 1]))) {
      inDouble = true;
    } else if (ch === ':') {
      const next = i + 1 < str.length ? str[i + 1] : '';
      const prev = i > 0 ? str[i - 1] : '';
      if (next === '' || /[ \t]/.test(next) || prev === "'" || prev === '"') {
        return i;
      }
    }
  }
  return -1;
}

const ALLOWED_PNPM_RESOLUTION_KEYS = Object.freeze(
  new Set(['integrity', 'tarball', 'type', 'repo', 'commit', 'directory', 'path', 'id']),
);

const ALLOWED_PNPM_PACKAGE_PROPS = Object.freeze(
  new Set([
    'resolution',
    'os',
    'cpu',
    'libc',
    'engines',
    'hasBin',
    'deprecated',
    'bundledDependencies',
    'peerDependencies',
    'peerDependenciesMeta',
    'optional',
    'dev',
    'dependencies',
    'optionalDependencies',
    'transitivePeerDependencies',
    'id',
    'name',
    'version',
    'patched',
    'requiresBuild',
    'bin',
    'peer',
  ]),
);

const NON_ASCII_WS_RE = /^[\t\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF]/;

function countAsciiLeadingSpacesStrict(line) {
  const m = /^ */.exec(line);
  const indent = m ? m[0].length : 0;
  const rest = line.slice(indent);
  if (NON_ASCII_WS_RE.test(rest)) {
    throw new Error(`pnpm_non_ascii_or_tab_indent_forbidden:${rest.slice(0, 40)}`);
  }
  return indent;
}

function hasUnterminatedQuote(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  if (s[0] === "'") {
    let closedAt = -1;
    for (let i = 1; i < s.length; i += 1) {
      if (s[i] === "'") {
        if (s[i + 1] === "'") {
          i += 1;
        } else {
          closedAt = i;
          break;
        }
      }
    }
    return closedAt !== s.length - 1;
  }
  if (s[0] === '"') {
    let closedAt = -1;
    for (let i = 1; i < s.length; i += 1) {
      if (s[i] === '\\') {
        i += 1;
        continue;
      }
      if (s[i] === '"') {
        closedAt = i;
        break;
      }
    }
    return closedAt !== s.length - 1;
  }
  return false;
}

function validateResolutionKV(rawKey, rawVal) {
  const keyTrim = String(rawKey || '').trim();
  const valTrim = String(rawVal || '').trim();
  if (!keyTrim || !valTrim) {
    throw new Error(`pnpm_resolution_empty_key_or_value:${keyTrim}:${valTrim.slice(0, 40)}`);
  }
  if (hasUnterminatedQuote(keyTrim) || hasUnterminatedQuote(valTrim)) {
    throw new Error(`pnpm_resolution_unterminated_quote:${keyTrim}`);
  }
  if (/^[&*!|>{[\]?]/.test(keyTrim) || /^[&*!|>{[\]?]/.test(valTrim)) {
    throw new Error(`pnpm_resolution_forbidden_yaml_syntax:${keyTrim}:${valTrim.slice(0, 40)}`);
  }
  const k = unquoteScalar(keyTrim);
  const v = unquoteScalar(valTrim);
  if (!k || !v) {
    throw new Error(`pnpm_resolution_empty_unquoted:${keyTrim}`);
  }
  if (!ALLOWED_PNPM_RESOLUTION_KEYS.has(k)) {
    throw new Error(`pnpm_resolution_unknown_key:${k}`);
  }
  return [k, v];
}

function parsePnpmInlineResolution(flowInner) {
  const res = {};
  const parts = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < flowInner.length; i += 1) {
    const ch = flowInner[i];
    if (inSingle) {
      cur += ch;
      if (ch === "'") {
        if (flowInner[i + 1] === "'") {
          cur += flowInner[i + 1];
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '\\' && i + 1 < flowInner.length) {
        cur += flowInner[i + 1];
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      cur += ch;
    } else if (ch === '"') {
      inDouble = true;
      cur += ch;
    } else if (ch === '{' || ch === '}' || ch === '[' || ch === ']') {
      throw new Error(`pnpm_inline_resolution_nested_flow:${flowInner.slice(0, 60)}`);
    } else if (ch === ',') {
      if (!cur.trim()) {
        throw new Error(`pnpm_inline_resolution_empty_item:${flowInner.slice(0, 60)}`);
      }
      parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (inSingle || inDouble) {
    throw new Error(`pnpm_inline_resolution_unterminated_quote:${flowInner.slice(0, 60)}`);
  }
  if (cur.trim()) parts.push(cur.trim());
  if (parts.length === 0) {
    throw new Error('pnpm_inline_resolution_empty_map');
  }

  for (const part of parts) {
    const colon = findMappingColon(part);
    if (colon <= 0) {
      throw new Error(`pnpm_inline_resolution_missing_colon:${part.slice(0, 60)}`);
    }
    const [k, v] = validateResolutionKV(part.slice(0, colon), part.slice(colon + 1));
    if (Object.prototype.hasOwnProperty.call(res, k)) {
      throw new Error(`pnpm_inline_resolution_duplicate_key:${k}`);
    }
    res[k] = v;
  }
  return res;
}

function parsePnpmPackageKey(rawKey) {
  let key = unquoteScalar(rawKey).trim().replace(/^\/+/, '');
  const parenIdx = key.indexOf('(');
  if (parenIdx >= 0) key = key.slice(0, parenIdx).trim();

  const npmAliasIdx = key.indexOf('@npm:');
  if (npmAliasIdx > 0) {
    key = key.slice(npmAliasIdx + '@npm:'.length).trim();
  }

  const searchFrom = key.startsWith('@') ? 1 : 0;
  const atIdx = key.indexOf('@', searchFrom);
  if (atIdx <= 0) return { name: '', version: '' };

  const name = key.slice(0, atIdx).trim();
  let version = key.slice(atIdx + 1).trim();
  if (!isLocalWorkspaceSpecifier(version) && !isRemoteNonRegistrySpecifier(version) && version.includes('_')) {
    version = version.split('_')[0].trim();
  }
  return { name, version };
}

const ALLOWED_PNPM_SNAPSHOT_PROPS = Object.freeze(
  new Set(['dependencies', 'optionalDependencies', 'transitivePeerDependencies', 'optional']),
);

const ALLOWED_PNPM_ROOT_KEYS = Object.freeze(
  new Set([
    'lockfileVersion',
    'settings',
    'importers',
    'packages',
    'snapshots',
    'overrides',
    'packageExtensionsChecksum',
    'patchedDependencies',
    'pnpmfileChecksum',
    'time',
    'catalogs',
    'catalog',
    'ignoredOptionalDependencies',
    'onlyBuiltDependencies',
    'neverBuiltDependencies',
    'allowBuilds',
    'packageManagerDependencies',
    'dependenciesMeta',
  ]),
);

/**
 * Pure helper: extract resolved entries from `pnpm-lock.yaml` (v6/v9 & v12 multi-document YAML).
 * Strictly validates bare CR, escaped scalars, column-0 doc markers, allowlisted root keys,
 * `lockfileVersion` per substantive document, 2-space package entry indent, and non-conflicting
 * version/resolution fields.
 */
export function extractPnpmLockEntries(rawYaml) {
  const text = String(rawYaml || '');
  if (/\r(?!\n)/.test(text)) {
    throw new Error('bare_carriage_return_forbidden');
  }
  const lines = text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));

  const seen = new Set();
  const entries = [];

  let section = null;
  let curPkg = null;
  let curSnap = false;
  let curSnapProps = null;
  let snapSubBlockKind = null;
  let inResolutionBlock = false;
  let resolutionIndent = 0;
  let docHasKeys = false;
  let docLockfileVersion = null;
  let docRootKeys = new Set();
  let docPackageKeys = new Set();
  let docSnapshotBaseKeys = new Set();
  let sawAnySubstantiveDoc = false;

  const validateDocLockfileVersion = () => {
    if (!docHasKeys) return;
    sawAnySubstantiveDoc = true;
    if (!docLockfileVersion || !/^[69](?:\.\d+)?$/.test(docLockfileVersion)) {
      throw new Error(`Unsupported or missing pnpm-lock.yaml lockfileVersion: ${String(docLockfileVersion)}`);
    }
    for (const snapBase of docSnapshotBaseKeys) {
      if (!docPackageKeys.has(snapBase)) {
        throw new Error(`pnpm_snapshot_missing_package:${snapBase.slice(0, 80)}`);
      }
    }
  };

  const flushPkg = () => {
    if (!curPkg) return;
    const res = curPkg.resolution || {};
    const { name: keyName, version: keyVer } = parsePnpmPackageKey(curPkg.key);
    const name = curPkg.metaName || keyName;

    if (
      curPkg.metaVersion &&
      keyVer &&
      !isLocalWorkspaceSpecifier(keyVer) &&
      !isRemoteNonRegistrySpecifier(keyVer) &&
      curPkg.metaVersion !== keyVer
    ) {
      throw new Error(`pnpm_entry_version_mismatch:${curPkg.metaVersion}!=${keyVer}`);
    }

    const version = curPkg.metaVersion || keyVer;
    const integrity = res.integrity ? String(res.integrity).trim() : '';
    const tarball = res.tarball ? String(res.tarball).trim() : '';

    if (!name) {
      throw new Error(`Unparseable pnpm package key: ${curPkg.key.slice(0, 80)}`);
    }

    const hasGitFields = Boolean(res.repo || res.commit || res.type === 'git');
    const hasRemoteSource =
      Boolean(tarball && !isLocalWorkspaceSpecifier(tarball)) ||
      hasGitFields ||
      isRemoteNonRegistrySpecifier(version);

    // Local ONLY when resolution itself is explicitly a local directory (`type: directory` + `directory`,
    // no integrity/tarball) or a local `file:` tarball. Registry-resolvable entries with missing integrity
    // (e.g. `{directory: x}` without `type: directory`, or `workspace:` keys with `{id: z}`) fail closed.
    const isLocalDirOrFileRes =
      (!integrity && !tarball && res.type === 'directory' && Boolean(res.directory)) ||
      Boolean(tarball && tarball.startsWith('file:'));
    const isLocal = !hasRemoteSource && isLocalDirOrFileRes;

    if (!isLocal) {
      let firstPartyPinned = false;
      let untrustedHostReason = null;

      if (tarball && hasGitFields) {
        // Conflicting tarball + git fields MUST fail closed as untrusted_host
        firstPartyPinned = false;
        untrustedHostReason = 'conflicting_tarball_and_git_resolution';
      } else if (integrity && hasGitFields) {
        // Conflicting integrity + git fields MUST fail closed as untrusted_host (integrity does not bind git fetch)
        firstPartyPinned = false;
        untrustedHostReason = 'conflicting_integrity_and_git_resolution';
      } else if (tarball) {
        firstPartyPinned = isPinnedFirstPartyGitDep(tarball);
      } else if (res.type === 'git') {
        firstPartyPinned = isPinnedFirstPartyGitDep('', res.repo || '', res.commit || '');
      }

      if (!firstPartyPinned && !untrustedHostReason) {
        if (hasGitFields) {
          untrustedHostReason = `git_resolution:${res.repo || res.commit || 'git'}`;
        } else if (isRemoteNonRegistrySpecifier(version)) {
          untrustedHostReason = `non_registry_version_source:${version}`;
        } else if (tarball) {
          const tbCheck = verifyTarballIdentity(tarball, name, version);
          if (!tbCheck.ok) {
            untrustedHostReason = tbCheck.reason;
          }
        }
      }

      const missingIntegrity = !firstPartyPinned && !integrity;
      const normalizedVersion = version || (untrustedHostReason || missingIntegrity ? 'unknown' : '');

      const dedupeKey = JSON.stringify([
        name,
        normalizedVersion,
        integrity,
        tarball,
        res.type || '',
        res.repo || '',
        res.commit || '',
        firstPartyPinned,
        untrustedHostReason || '',
      ]);
      if (!seen.has(dedupeKey)) {
        seen.add(dedupeKey);
        entries.push({
          name,
          version: normalizedVersion,
          integrity: integrity || null,
          tarball: tarball || null,
          first_party_pinned: firstPartyPinned,
          untrusted_host_reason: untrustedHostReason,
          missing_integrity: missingIntegrity,
        });
      }
    }
    curPkg = null;
    inResolutionBlock = false;
    inBlockScalarIndent = -1;
    inAllowedSubBlock = false;
  };

  let inBlockScalarIndent = -1;
  let inAllowedSubBlock = false;

  for (const rawLine of lines) {
    if (/^[ ]*$/.test(rawLine)) continue;

    // Inside a YAML block scalar (e.g. `deprecated: >-`), skip strictly deeper lines verbatim
    if (inBlockScalarIndent >= 0) {
      const rawIndent = /^ */.exec(rawLine)[0].length;
      if (rawIndent > inBlockScalarIndent) continue;
      inBlockScalarIndent = -1;
    }

    if (/^[ ]*#/.test(rawLine)) continue;

    // Validate balanced quotes (handling `''` and `\"`/`\\`) and balanced flow collections
    // across EVERY structural line (including skipped root sections and allowed sub-blocks).
    const cleaned = stripCommentAndValidateYamlLine(rawLine);
    const trimmed = cleaned.trim();
    if (!trimmed) continue;

    const indent = countAsciiLeadingSpacesStrict(cleaned);

    // Treat `---` / `...` as document boundaries ONLY at column 0 (`indent === 0`)
    if (indent === 0) {
      if (trimmed === '---' || trimmed === '...') {
        flushPkg();
        validateDocLockfileVersion();
        docHasKeys = false;
        docLockfileVersion = null;
        docRootKeys = new Set();
        docPackageKeys = new Set();
        docSnapshotBaseKeys = new Set();
        section = null;
        curSnap = false;
        curSnapProps = null;
        snapSubBlockKind = null;
        continue;
      }
      if (/^---/.test(trimmed)) {
        throw new Error(`unsupported_yaml_doc_marker:${trimmed.slice(0, 60)}`);
      }
      if (/^\?(?:\s|$)/.test(trimmed)) {
        throw new Error(`yaml_explicit_key_forbidden:${trimmed.slice(0, 60)}`);
      }

      flushPkg();
      curSnap = false;
      curSnapProps = null;
      snapSubBlockKind = null;
      docHasKeys = true;

      const quotedSectionMatch = /^['"](packages|snapshots)['"]\s*:/.exec(trimmed);
      if (quotedSectionMatch) {
        throw new Error(`Unsupported quoted ${quotedSectionMatch[1]} section header: ${trimmed.slice(0, 60)}`);
      }
      const rootMatch = /^([A-Za-z][A-Za-z0-9_-]*):(.*)$/.exec(trimmed);
      if (!rootMatch) {
        throw new Error(`Unsupported pnpm root line: ${trimmed.slice(0, 60)}`);
      }
      const rootKey = rootMatch[1];
      const rootRest = rootMatch[2].trim();
      if (!ALLOWED_PNPM_ROOT_KEYS.has(rootKey)) {
        throw new Error(`Unsupported pnpm root key: ${rootKey}`);
      }
      if (docRootKeys.has(rootKey)) {
        throw new Error(`pnpm_duplicate_root_key:${rootKey}`);
      }
      docRootKeys.add(rootKey);

      if (rootKey === 'packages') {
        if (!rootRest) {
          section = 'packages';
        } else if (rootRest === '{}') {
          section = null;
        } else {
          throw new Error(`Unsupported flow/inline packages section: ${trimmed.slice(0, 60)}`);
        }
        continue;
      }
      if (rootKey === 'lockfileVersion') {
        docLockfileVersion = unquoteScalar(rootRest);
        section = null;
        continue;
      }
      if (rootKey === 'snapshots') {
        if (!rootRest) {
          section = 'snapshots';
        } else if (rootRest === '{}') {
          section = null;
        } else {
          throw new Error(`Unsupported flow/inline snapshots section: ${trimmed.slice(0, 60)}`);
        }
      } else {
        section = null;
      }
      continue;
    }

    if (!docHasKeys) {
      throw new Error(`unexpected_indented_root_line:${trimmed.slice(0, 60)}`);
    }

    if (section === 'snapshots') {
      if (indent === 2) {
        curSnap = false;
        curSnapProps = null;
        snapSubBlockKind = null;
        if (/^\?(?:\s|$)/.test(trimmed)) {
          throw new Error(`Unsupported explicit YAML key in snapshots section: ${trimmed.slice(0, 60)}`);
        }
        const colon = findMappingColon(trimmed);
        if (colon <= 0) {
          throw new Error(`Unparseable pnpm snapshots entry line: ${trimmed.slice(0, 60)}`);
        }
        const rawSnapKey = trimmed.slice(0, colon).trim();
        const snapRemainder = trimmed.slice(colon + 1).trim();
        if (snapRemainder && snapRemainder !== '{}') {
          throw new Error(`pnpm_snapshot_key_inline_value_forbidden:${trimmed.slice(0, 60)}`);
        }
        const unquotedSnap = unquoteScalar(rawSnapKey).trim();
        const parenIdx = unquotedSnap.indexOf('(');
        const baseSnapKey = (parenIdx >= 0 ? unquotedSnap.slice(0, parenIdx) : unquotedSnap).trim();
        if (!baseSnapKey) {
          throw new Error(`Unparseable pnpm snapshot key: ${rawSnapKey.slice(0, 60)}`);
        }
        docSnapshotBaseKeys.add(baseSnapKey);
        if (!snapRemainder) {
          curSnap = true;
          curSnapProps = new Set();
        }
        continue;
      }

      if (!curSnap) {
        throw new Error(`unexpected_pnpm_snapshots_indent:${indent}:${trimmed.slice(0, 60)}`);
      }

      if (indent === 4) {
        snapSubBlockKind = null;
        if (/^\?(?:\s|$)/.test(trimmed)) {
          throw new Error(`Unsupported explicit YAML key in snapshot props: ${trimmed.slice(0, 60)}`);
        }
        const colon = findMappingColon(trimmed);
        if (colon <= 0) {
          throw new Error(`pnpm_snapshot_prop_missing_colon:${trimmed.slice(0, 60)}`);
        }
        const prop = unquoteScalar(trimmed.slice(0, colon));
        if (!ALLOWED_PNPM_SNAPSHOT_PROPS.has(prop)) {
          throw new Error(`pnpm_snapshot_unknown_prop:${prop}`);
        }
        if (curSnapProps.has(prop)) {
          throw new Error(`pnpm_snapshot_duplicate_prop:${prop}`);
        }
        curSnapProps.add(prop);
        const val = trimmed.slice(colon + 1).trim();
        if (hasUnterminatedQuote(val)) {
          throw new Error(`pnpm_snapshot_prop_unterminated_quote:${prop}`);
        }
        if (/^[|>][+-]?\d*$/.test(val) || /^[&*!]/.test(val)) {
          throw new Error(`pnpm_snapshot_prop_forbidden_syntax:${prop}:${val.slice(0, 40)}`);
        }
        if (prop === 'optional') {
          if (val !== 'true' && val !== 'false') {
            throw new Error(`pnpm_snapshot_optional_invalid:${val.slice(0, 40)}`);
          }
        } else if (prop === 'dependencies' || prop === 'optionalDependencies') {
          if (!val) {
            snapSubBlockKind = 'map';
          } else if (val !== '{}') {
            throw new Error(`pnpm_snapshot_deps_inline_forbidden:${prop}:${val.slice(0, 40)}`);
          }
        } else if (prop === 'transitivePeerDependencies') {
          if (!val) {
            snapSubBlockKind = 'list';
          } else if (val !== '[]') {
            throw new Error(`pnpm_snapshot_tpd_inline_forbidden:${val.slice(0, 40)}`);
          }
        }
        continue;
      }

      if (indent === 6 && snapSubBlockKind) {
        if (snapSubBlockKind === 'list') {
          if (!trimmed.startsWith('- ')) {
            throw new Error(`pnpm_snapshot_list_item_invalid:${trimmed.slice(0, 60)}`);
          }
          const item = trimmed.slice(2).trim();
          if (!item || /^[&*!|>{[\]?]/.test(item) || hasUnterminatedQuote(item)) {
            throw new Error(`pnpm_snapshot_list_item_forbidden:${item.slice(0, 40)}`);
          }
          unquoteScalar(item);
        } else {
          if (/^\?(?:\s|$)/.test(trimmed)) {
            throw new Error(`pnpm_snapshot_map_explicit_key_forbidden:${trimmed.slice(0, 60)}`);
          }
          const colon = findMappingColon(trimmed);
          if (colon <= 0) {
            throw new Error(`pnpm_snapshot_map_missing_colon:${trimmed.slice(0, 60)}`);
          }
          const depKey = trimmed.slice(0, colon).trim();
          const depVal = trimmed.slice(colon + 1).trim();
          if (!depKey || !depVal || /^[&*!|>{[\]?]/.test(depVal) || hasUnterminatedQuote(depKey) || hasUnterminatedQuote(depVal)) {
            throw new Error(`pnpm_snapshot_map_invalid:${trimmed.slice(0, 60)}`);
          }
          unquoteScalar(depKey);
          unquoteScalar(depVal);
        }
        continue;
      }

      throw new Error(`pnpm_unexpected_snapshot_indent:${indent}:${trimmed.slice(0, 60)}`);
    }

    if (section !== 'packages') {
      // Allow legitimate block scalar bodies inside ignored root sections (e.g., importers/overrides),
      // while rejecting compact sequence/explicit-key block scalar headers (`- a: |`, `? a: |`, `- - a: |`)
      // whose sibling keys sit deeper than the line's leading indent.
      const colon = findMappingColon(trimmed);
      if (colon > 0 && /^[|>](?:[+-]?\d+|\d+[+-]?|[+-])?$/.test(trimmed.slice(colon + 1).trim())) {
        if (/^[-?](?:\s|$)/.test(trimmed)) {
          throw new Error(`pnpm_block_scalar_in_compact_entry_forbidden:${trimmed.slice(0, 60)}`);
        }
        inBlockScalarIndent = indent;
      }
      continue;
    }

    if (indent === 2) {
      flushPkg();
      if (/^\?(?:\s|$)/.test(trimmed)) {
        throw new Error(`Unsupported explicit YAML key in packages section: ${trimmed.slice(0, 60)}`);
      }
      const colon = findMappingColon(trimmed);
      if (colon <= 0) {
        throw new Error(`Unparseable pnpm packages entry line: ${trimmed.slice(0, 60)}`);
      }
      const rawKey = trimmed.slice(0, colon).trim();
      const keyRemainder = trimmed.slice(colon + 1).trim();
      if (keyRemainder) {
        throw new Error(`pnpm_package_key_inline_value_forbidden:${trimmed.slice(0, 60)}`);
      }
      // Validate rawKey scalar quoting (reject backslash escapes) and record per-doc package key
      const unquotedPkgKey = unquoteScalar(rawKey).trim();
      docPackageKeys.add(unquotedPkgKey);
      curPkg = {
        key: rawKey,
        resolution: {},
        seenResolution: false,
        seenMetaName: false,
        seenMetaVersion: false,
        metaName: '',
        metaVersion: '',
      };
      inResolutionBlock = false;
      inAllowedSubBlock = false;
      continue;
    }

    if (!curPkg) {
      throw new Error(`unexpected_pnpm_packages_indent:${indent}:${trimmed.slice(0, 60)}`);
    }

    if (inResolutionBlock) {
      if (indent > resolutionIndent) {
        if (indent !== resolutionIndent + 2) {
          throw new Error(`pnpm_resolution_nested_indent_forbidden:${indent}:${trimmed.slice(0, 60)}`);
        }
        const colon = findMappingColon(trimmed);
        if (colon <= 0) {
          throw new Error(`pnpm_resolution_missing_colon:${trimmed.slice(0, 60)}`);
        }
        const [k, v] = validateResolutionKV(trimmed.slice(0, colon), trimmed.slice(colon + 1));
        if (Object.prototype.hasOwnProperty.call(curPkg.resolution, k)) {
          throw new Error(`pnpm_resolution_duplicate_key:${k}`);
        }
        curPkg.resolution[k] = v;
        continue;
      }
      inResolutionBlock = false;
    }

    if (inAllowedSubBlock) {
      if (indent > 4) {
        const colon = findMappingColon(trimmed);
        if (colon > 0 && /^[|>](?:[+-]?\d+|\d+[+-]?|[+-])?$/.test(trimmed.slice(colon + 1).trim())) {
          if (/^[-?](?:\s|$)/.test(trimmed)) {
            throw new Error(`pnpm_block_scalar_in_compact_entry_forbidden:${trimmed.slice(0, 60)}`);
          }
          inBlockScalarIndent = indent;
        }
        continue;
      }
      inAllowedSubBlock = false;
    }

    if (indent === 4) {
      const colon = findMappingColon(trimmed);
      if (colon <= 0) {
        throw new Error(`pnpm_package_prop_missing_colon:${trimmed.slice(0, 60)}`);
      }
      const prop = unquoteScalar(trimmed.slice(0, colon));
      if (!ALLOWED_PNPM_PACKAGE_PROPS.has(prop)) {
        throw new Error(`pnpm_package_unknown_prop:${prop}`);
      }
      const val = trimmed.slice(colon + 1).trim();
      if (hasUnterminatedQuote(val)) {
        throw new Error(`pnpm_package_prop_unterminated_quote:${prop}`);
      }
      if (/^[|>](?:[+-]?\d+|\d+[+-]?|[+-])?$/.test(val)) {
        if (/^[-?](?:\s|$)/.test(trimmed)) {
          throw new Error(`pnpm_block_scalar_in_compact_entry_forbidden:${trimmed.slice(0, 60)}`);
        }
        if (prop === 'resolution' || prop === 'name' || prop === 'version') {
          throw new Error(`pnpm_block_scalar_forbidden_for_${prop}`);
        }
        inBlockScalarIndent = indent;
        continue;
      }
      if ((val.startsWith('{') && !val.endsWith('}')) || (val.startsWith('[') && !val.endsWith(']'))) {
        throw new Error(`pnpm_package_prop_unterminated_flow:${prop}:${val.slice(0, 40)}`);
      }

      if (prop === 'resolution') {
        if (curPkg.seenResolution) {
          throw new Error(`pnpm_package_duplicate_resolution:${curPkg.key}`);
        }
        curPkg.seenResolution = true;
        if (!val) {
          inResolutionBlock = true;
          resolutionIndent = indent;
        } else if (val.startsWith('{') && val.endsWith('}')) {
          Object.assign(curPkg.resolution, parsePnpmInlineResolution(val.slice(1, -1)));
        } else {
          throw new Error(`pnpm_resolution_invalid_value:${val.slice(0, 60)}`);
        }
      } else if (prop === 'name') {
        if (curPkg.seenMetaName) {
          throw new Error(`pnpm_package_duplicate_name:${curPkg.key}`);
        }
        if (!val || /^[&*!|>{[\]?]/.test(val)) {
          throw new Error(`pnpm_package_name_invalid:${val.slice(0, 40)}`);
        }
        curPkg.seenMetaName = true;
        curPkg.metaName = unquoteScalar(val);
      } else if (prop === 'version') {
        if (curPkg.seenMetaVersion) {
          throw new Error(`pnpm_package_duplicate_version:${curPkg.key}`);
        }
        if (!val || /^[&*!|>{[\]?]/.test(val)) {
          throw new Error(`pnpm_package_version_invalid:${val.slice(0, 40)}`);
        }
        curPkg.seenMetaVersion = true;
        curPkg.metaVersion = unquoteScalar(val);
      } else if (!val) {
        inAllowedSubBlock = true;
      }
      continue;
    }

    // Any indent under curPkg other than 2, 4, active resolution block, or active allowed sub-block fails closed!
    throw new Error(`pnpm_unexpected_package_indent:${indent}:${trimmed.slice(0, 60)}`);
  }

  flushPkg();
  validateDocLockfileVersion();
  if (!sawAnySubstantiveDoc) {
    throw new Error('Empty pnpm-lock.yaml document');
  }
  entries.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  return entries;
}

async function fetchJsonWithRetry(
  url,
  {
    fetchFn = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
  } = {},
) {
  let lastErr = null;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      const res = await fetchFn(url, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        const data = await res.json();
        return { ok: true, status: res.status, data };
      }
      if (res.status < 500 && res.status !== 429) {
        return { ok: false, status: res.status, error: `HTTP ${res.status}` };
      }
      lastErr = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    if (attempt < maxRetries && retryDelayMs > 0) {
      await delay(retryDelayMs * (attempt + 1));
    }
  }
  const msg =
    lastErr?.name === 'TimeoutError'
      ? `timeout (${timeoutMs}ms)`
      : String(lastErr?.message || lastErr || 'fetch_error');
  return { ok: false, status: 0, error: msg };
}

function hydrateKeyObjects(rawKeys) {
  const out = [];
  for (const k of rawKeys || []) {
    if (!isPlainObject(k) || typeof k.keyid !== 'string' || typeof k.key !== 'string') continue;
    // Reject keys with malformed non-null expires timestamps fail-closed
    if (k.expires !== null && k.expires !== undefined) {
      if (typeof k.expires !== 'string' || !k.expires.trim() || Number.isNaN(Date.parse(k.expires))) {
        continue;
      }
    }
    try {
      const pem = spkiBase64ToPem(k.key);
      const publicKeyObj = crypto.createPublicKey(pem);
      out.push({
        keyid: k.keyid,
        keytype: k.keytype || 'ecdsa-sha2-nistp256',
        scheme: k.scheme || 'ecdsa-sha2-nistp256',
        key: k.key,
        expires: typeof k.expires === 'string' ? k.expires.trim() : null,
        pem,
        publicKeyObj,
      });
    } catch {
      // Skip malformed key entries
    }
  }
  return out;
}

function atomicWriteJson(filePath, obj) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, filePath);
}

export function loadProvenanceCache(cachePath = DEFAULT_CACHE_PATH) {
  if (!cachePath) return { schema_version: 1, keys: null, packages: {} };
  try {
    const raw = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    if (isPlainObject(raw) && isPlainObject(raw.packages)) {
      return {
        schema_version: 1,
        keys: isPlainObject(raw.keys) ? raw.keys : null,
        packages: raw.packages,
      };
    }
  } catch {
    // Missing or corrupt cache -> start fresh
  }
  return { schema_version: 1, keys: null, packages: {} };
}

export function saveProvenanceCache(cache, cachePath = DEFAULT_CACHE_PATH) {
  if (!cachePath) return;
  atomicWriteJson(cachePath, cache);
}

function loadTimesCacheOptional(timesCachePath = DEFAULT_TIMES_CACHE_PATH) {
  if (!timesCachePath) return {};
  try {
    const raw = JSON.parse(fs.readFileSync(timesCachePath, 'utf8'));
    return isPlainObject(raw) ? raw : {};
  } catch {
    return {};
  }
}

function lookupPublishTimeFromTimesCache(timesCache, pkgName, version) {
  const entry = timesCache?.[pkgName];
  if (!isPlainObject(entry)) return null;
  const timesMap = isPlainObject(entry.times) ? entry.times : isPlainObject(entry.time) ? entry.time : null;
  if (!timesMap) return null;
  const ts = timesMap[version];
  return typeof ts === 'string' && ts.trim() ? ts.trim() : null;
}

/**
 * Fetch and cache npm's official registry signing keys from `https://registry.npmjs.org/-/npm/v1/keys`.
 * Fails closed (`no_valid_npm_registry_keys`) if 0 usable SPKI public keys are hydrated.
 */
export async function loadNpmRegistryKeys({
  keysUrl = NPM_KEYS_URL,
  fetchFn = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  retryDelayMs = DEFAULT_RETRY_DELAY_MS,
  cache = null,
  nowMs = Date.now(),
} = {}) {
  if (cache && isPlainObject(cache.keys) && Array.isArray(cache.keys.keys) && cache.keys.keys.length > 0) {
    const fetchedMs = Date.parse(cache.keys.fetched_at_utc || '');
    if (!Number.isNaN(fetchedMs) && nowMs - fetchedMs < KEYS_CACHE_TTL_MS) {
      const hydratedCached = hydrateKeyObjects(cache.keys.keys);
      if (hydratedCached.length > 0) return hydratedCached;
    }
  }

  const res = await fetchJsonWithRetry(keysUrl, { fetchFn, timeoutMs, maxRetries, retryDelayMs });
  if (!res.ok) {
    throw new Error(`Failed to fetch npm registry keys from ${keysUrl}: ${res.error}`);
  }
  if (!isPlainObject(res.data) || !Array.isArray(res.data.keys) || res.data.keys.length === 0) {
    throw new Error(`no_valid_npm_registry_keys: empty keys payload from ${keysUrl}`);
  }

  const hydrated = hydrateKeyObjects(res.data.keys);
  if (hydrated.length === 0) {
    throw new Error(`no_valid_npm_registry_keys: 0 usable public keys in payload from ${keysUrl}`);
  }

  if (cache) {
    cache.keys = {
      fetched_at_utc: new Date(nowMs).toISOString(),
      keys: res.data.keys,
    };
  }
  return hydrated;
}

/**
 * Fetch per-(name, version) dist metadata from npm registry with optional disk cache.
 */
export async function fetchPackageVersionDist(
  name,
  version,
  {
    registryBaseUrl = NPM_REGISTRY_BASE,
    fetchFn = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
    cache = null,
    nowMs = Date.now(),
    cacheTtlMs = CACHE_TTL_MS,
  } = {},
) {
  const cacheKey = `${name}@${version}`;
  if (
    cache &&
    isPlainObject(cache.packages) &&
    isPlainObject(cache.packages[cacheKey]) &&
    Object.prototype.hasOwnProperty.call(cache.packages[cacheKey], 'bundle_dependencies')
  ) {
    const cached = cache.packages[cacheKey];
    const fetchedMs = Date.parse(cached.fetched_at_utc || '');
    if (!Number.isNaN(fetchedMs) && nowMs - fetchedMs < cacheTtlMs) {
      return { ok: true, cached: true, dist: cached };
    }
  }

  const base = registryBaseUrl.replace(/\/+$/, '');
  const url = `${base}/${encodeNpmPackagePath(name)}/${encodeURIComponent(version)}`;
  const res = await fetchJsonWithRetry(url, { fetchFn, timeoutMs, maxRetries, retryDelayMs });
  if (!res.ok) {
    return { ok: false, cached: false, error: res.error, status: res.status };
  }

  const dist = isPlainObject(res.data?.dist) ? res.data.dist : {};
  const rawBundle =
    res.data?.bundleDependencies !== undefined ? res.data.bundleDependencies : res.data?.bundledDependencies;
  let bundleDependencies = [];
  let bundledAllowedDeps = [];
  if (rawBundle === true) {
    bundleDependencies = true;
    const depSet = new Set([
      ...(isPlainObject(res.data?.dependencies) ? Object.keys(res.data.dependencies) : []),
      ...(isPlainObject(res.data?.optionalDependencies) ? Object.keys(res.data.optionalDependencies) : []),
    ]);
    bundledAllowedDeps = [...depSet].sort();
  } else if (Array.isArray(rawBundle)) {
    bundleDependencies = rawBundle.filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim());
  }
  const record = {
    integrity: typeof dist.integrity === 'string' ? dist.integrity : null,
    signatures: Array.isArray(dist.signatures) ? dist.signatures : [],
    attestations: isPlainObject(dist.attestations) ? dist.attestations : null,
    bundle_dependencies: bundleDependencies,
    ...(rawBundle === true ? { bundled_allowed_deps: bundledAllowedDeps } : {}),
    published_at: null,
    fetched_at_utc: new Date(nowMs).toISOString(),
  };

  if (cache && isPlainObject(cache.packages)) {
    cache.packages[cacheKey] = record;
  }

  return { ok: true, cached: false, dist: record };
}

async function fetchPackumentTimeMap(
  name,
  {
    registryBaseUrl = NPM_REGISTRY_BASE,
    fetchFn = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
  } = {},
) {
  const base = registryBaseUrl.replace(/\/+$/, '');
  const url = `${base}/${encodeNpmPackagePath(name)}`;
  const res = await fetchJsonWithRetry(url, { fetchFn, timeoutMs, maxRetries, retryDelayMs });
  if (!res.ok) return { ok: false, timeMap: null, error: res.error };
  const timeMap = isPlainObject(res.data?.time) ? res.data.time : null;
  return { ok: Boolean(timeMap), timeMap, error: timeMap ? null : 'missing_packument_time_map' };
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  const maxWorkers = Math.max(1, Math.min(limit, items.length || 1));
  let idx = 0;

  async function loop() {
    while (idx < items.length) {
      const cur = idx;
      idx += 1;
      results[cur] = await worker(items[cur], cur);
    }
  }

  await Promise.all(Array.from({ length: maxWorkers }, () => loop()));
  return results;
}

export function loadFleetReposList(fleetReposPyPath = path.join(SCRIPT_DIR, 'repo-registry.py')) {
  try {
    const text = fs.readFileSync(fleetReposPyPath, 'utf8');
    const m = /ALL_REPOS\s*(?::[^=]+)?=\s*\(([\s\S]*?)\)/.exec(text);
    if (m) {
      const repos = [...m[1].matchAll(/["']([^"']+)["']/g)].map((x) => x[1]).filter(Boolean);
      if (repos.length > 0) return repos;
    }
  } catch {
    // Fallback to built-in list
  }
  return [...FALLBACK_ALL_REPOS];
}

export function listRepoLockfiles(repo, swarmDir = DEFAULT_SWARM_DIR) {
  const repoDir = path.join(swarmDir, repo);
  const out = execFileSync('git', ['-C', repoDir, 'ls-tree', '-r', '-z', '--name-only', 'origin/main'], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return out
    .split('\0')
    .filter(
      (f) =>
        f &&
        !isIgnoredPath(f) &&
        (f === 'package-lock.json' ||
          f.endsWith('/package-lock.json') ||
          f === 'npm-shrinkwrap.json' ||
          f.endsWith('/npm-shrinkwrap.json') ||
          f === 'pnpm-lock.yaml' ||
          f.endsWith('/pnpm-lock.yaml')),
    )
    .sort();
}

function readRepoOriginMainFile(repo, relPath, swarmDir = DEFAULT_SWARM_DIR) {
  const repoDir = path.join(swarmDir, repo);
  return execFileSync('git', ['-C', repoDir, 'show', `origin/main:${relPath}`], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function distUsesOnlyExpiredKeys(dist, keys, nowMs) {
  const sigs = Array.isArray(dist?.signatures) ? dist.signatures : [];
  if (sigs.length === 0) return false;
  const keyMap = new Map(keys.map((k) => [k.keyid, k]));
  let hasExpired = false;
  for (const s of sigs) {
    const k = keyMap.get(s?.keyid);
    if (!k) continue;
    const expMs = k.expires ? Date.parse(k.expires) : Number.NaN;
    if (k.expires && !Number.isNaN(expMs) && expMs <= nowMs) {
      hasExpired = true;
    } else {
      return false; // has an active key signature
    }
  }
  return hasExpired;
}

/**
 * Audit one or more repositories' `origin/main` lockfiles against npm official ECDSA keys & SLSA provenance.
 */
export async function auditRepos(
  repos,
  {
    swarmDir = DEFAULT_SWARM_DIR,
    cachePath = DEFAULT_CACHE_PATH,
    timesCachePath = DEFAULT_TIMES_CACHE_PATH,
    useCache = true,
    maxConcurrency = DEFAULT_MAX_CONCURRENCY,
    fetchFn = globalThis.fetch,
    registryBaseUrl = NPM_REGISTRY_BASE,
    keysUrl = NPM_KEYS_URL,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
    nowMs = Date.now(),
  } = {},
) {
  const cache = useCache ? loadProvenanceCache(cachePath) : null;
  const timesCache = loadTimesCacheOptional(timesCachePath);
  const keys = await loadNpmRegistryKeys({
    keysUrl,
    fetchFn,
    timeoutMs,
    maxRetries,
    retryDelayMs,
    cache,
    nowMs,
  });

  const errors = [];
  const repoLockEntries = new Map();
  const uniquePkgVersions = new Map();
  let lockfilesChecked = 0;

  for (const repo of repos) {
    let lockfiles;
    try {
      lockfiles = listRepoLockfiles(repo, swarmDir);
    } catch (err) {
      errors.push({ repo, lockfile: null, package: null, error: `git_ls_tree_failed:${err.message}` });
      repoLockEntries.set(repo, { lockfiles: 0, entries: [] });
      continue;
    }

    const entries = [];
    for (const lf of lockfiles) {
      lockfilesChecked += 1;
      try {
        const raw = readRepoOriginMainFile(repo, lf, swarmDir);
        const isNpmLock =
          lf === 'package-lock.json' ||
          lf.endsWith('/package-lock.json') ||
          lf === 'npm-shrinkwrap.json' ||
          lf.endsWith('/npm-shrinkwrap.json');
        const parsed = isNpmLock
          ? extractPackageLockEntries(raw)
          : extractPnpmLockEntries(raw);
        if (parsed.length === 0) {
          let expectsEntries = false;
          if (isNpmLock) {
            const j = JSON.parse(raw);
            expectsEntries = Object.keys(j?.packages || {}).some((k) => k.includes('node_modules/'));
          } else {
            expectsEntries = /(?:^|\n)packages:\n  \S/.test(raw) || /(?:^|\n)    (?:dependencies|devDependencies):\n      \S/.test(raw);
          }
          if (expectsEntries) {
            errors.push({ repo, lockfile: lf, package: null, error: 'lockfile_extracted_zero_packages' });
          }
        }
        for (const item of parsed) {
          entries.push({ lockfile: lf, ...item });
          if (
            !item.bundled_under &&
            !item.first_party_pinned &&
            !item.untrusted_host_reason &&
            item.version &&
            item.version !== 'unknown'
          ) {
            const pvKey = `${item.name}@${item.version}`;
            if (!uniquePkgVersions.has(pvKey)) {
              uniquePkgVersions.set(pvKey, { name: item.name, version: item.version });
            }
          }
        }
      } catch (err) {
        errors.push({ repo, lockfile: lf, package: null, error: `lockfile_parse_failed:${err.message}` });
      }
    }
    repoLockEntries.set(repo, { lockfiles: lockfiles.length, entries });
  }

  // Fetch registry dist metadata once per unique (name, version) across all repos
  const uniqueList = [...uniquePkgVersions.values()];
  const distByKey = new Map();
  let cacheHits = 0;
  let networkFetches = 0;

  await runWithConcurrency(uniqueList, maxConcurrency, async ({ name, version }) => {
    const pvKey = `${name}@${version}`;
    const res = await fetchPackageVersionDist(name, version, {
      registryBaseUrl,
      fetchFn,
      timeoutMs,
      maxRetries,
      retryDelayMs,
      cache,
      nowMs,
    });
    if (res.ok) {
      if (res.cached) cacheHits += 1;
      else networkFetches += 1;
      distByKey.set(pvKey, { ok: true, dist: res.dist });
    } else {
      distByKey.set(pvKey, { ok: false, error: res.error });
    }
  });

  // For any package signed exclusively by an expired key, ensure we have its exact publish timestamp
  // (from dist cache -> .npm-times-cache.json -> live packument time map) so historical vs post-expiry is exact
  const pkgsNeedingPackumentTime = new Set();
  for (const { name, version } of uniqueList) {
    const pvKey = `${name}@${version}`;
    const lookup = distByKey.get(pvKey);
    if (!lookup || !lookup.ok) continue;
    if (!distUsesOnlyExpiredKeys(lookup.dist, keys, nowMs)) continue;
    if (typeof lookup.dist.published_at === 'string' && lookup.dist.published_at) continue;
    const fromTimes = lookupPublishTimeFromTimesCache(timesCache, name, version);
    if (fromTimes) {
      lookup.dist.published_at = fromTimes;
      continue;
    }
    pkgsNeedingPackumentTime.add(name);
  }

  if (pkgsNeedingPackumentTime.size > 0) {
    const packumentTimesByPkg = new Map();
    await runWithConcurrency([...pkgsNeedingPackumentTime], maxConcurrency, async (pkgName) => {
      const res = await fetchPackumentTimeMap(pkgName, {
        registryBaseUrl,
        fetchFn,
        timeoutMs,
        maxRetries,
        retryDelayMs,
      });
      if (res.ok && res.timeMap) {
        packumentTimesByPkg.set(pkgName, res.timeMap);
      }
    });
    for (const { name, version } of uniqueList) {
      const pvKey = `${name}@${version}`;
      const lookup = distByKey.get(pvKey);
      if (!lookup || !lookup.ok || lookup.dist.published_at) continue;
      const tMap = packumentTimesByPkg.get(name);
      if (tMap && typeof tMap[version] === 'string' && tMap[version].trim()) {
        lookup.dist.published_at = tMap[version].trim();
      }
    }
  }

  if (useCache && cache && cachePath) {
    try {
      saveProvenanceCache(cache, cachePath);
    } catch (err) {
      errors.push({ repo: null, lockfile: null, package: null, error: `cache_write_failed:${err.message}` });
    }
  }

  let totalPackages = 0;
  let verifiedSignatures = 0;
  let invalidSignatures = 0;
  let missingSignatures = 0;
  let unknownKeySignatures = 0;
  let integrityMismatches = 0;
  let untrustedHostCount = 0;
  let missingIntegrityCount = 0;
  let firstPartyPinnedCount = 0;
  let slsaAttestedCount = 0;

  const invalid = [];
  const missing = [];
  const integrityMismatch = [];
  const untrustedHost = [];
  const missingIntegrity = [];
  const firstPartyPinned = [];
  const byRepo = {};

  for (const repo of repos) {
    const { lockfiles, entries } = repoLockEntries.get(repo) || { lockfiles: 0, entries: [] };
    const repoSeen = new Set();
    let repoPackages = 0;
    let repoVerified = 0;
    let repoInvalid = 0;
    let repoUnknownKey = 0;
    let repoMissing = 0;
    let repoUntrustedHost = 0;
    let repoMissingIntegrity = 0;
    let repoFirstPartyPinned = 0;
    let repoSlsa = 0;

    const verifiedParents = new Map();
    const verifiedByRepoKey = new Map();
    const deferredBundled = [];

    for (const ent of entries) {
      if (ent.bundled_under) {
        deferredBundled.push(ent);
        continue;
      }
      const repoKey = JSON.stringify([
        ent.name,
        ent.version,
        ent.integrity || '',
        ent.tarball || '',
        Boolean(ent.first_party_pinned),
        ent.untrusted_host_reason || '',
        '',
      ]);
      if (repoSeen.has(repoKey)) {
        if (verifiedByRepoKey.has(repoKey)) {
          verifiedParents.set(`${ent.lockfile}\0${ent.name}@${ent.version}`, verifiedByRepoKey.get(repoKey));
        }
        continue;
      }
      repoSeen.add(repoKey);

      const safeVersion = ent.version || 'unknown';

      if (ent.first_party_pinned) {
        firstPartyPinnedCount += 1;
        repoFirstPartyPinned += 1;
        firstPartyPinned.push({
          repo,
          lockfile: ent.lockfile,
          package: ent.name,
          version: safeVersion,
          source: ent.tarball || safeVersion,
        });
        continue;
      }

      if (ent.untrusted_host_reason) {
        totalPackages += 1;
        repoPackages += 1;
        untrustedHostCount += 1;
        repoUntrustedHost += 1;
        untrustedHost.push({
          repo,
          lockfile: ent.lockfile,
          package: ent.name,
          version: safeVersion,
          tarball: ent.tarball,
          reason: ent.untrusted_host_reason,
          severity: 'high',
        });
        if (ent.missing_integrity) {
          missingIntegrityCount += 1;
          repoMissingIntegrity += 1;
          missingIntegrity.push({
            repo,
            lockfile: ent.lockfile,
            package: ent.name,
            version: safeVersion,
            severity: 'high',
          });
        }
        continue;
      }

      const pvKey = `${ent.name}@${ent.version}`;
      const lookup = distByKey.get(pvKey);
      if (!lookup || !lookup.ok) {
        if (ent.missing_integrity) {
          missingIntegrityCount += 1;
          repoMissingIntegrity += 1;
          missingIntegrity.push({
            repo,
            lockfile: ent.lockfile,
            package: ent.name,
            version: safeVersion,
            severity: 'high',
          });
        }
        errors.push({
          repo,
          lockfile: ent.lockfile,
          package: pvKey,
          error: lookup ? lookup.error : 'missing_lookup',
        });
        continue;
      }

      const verified = verifyPackageProvenance({
        name: ent.name,
        version: ent.version,
        lockfileIntegrity: ent.integrity,
        registryDist: lookup.dist,
        keys,
        nowMs,
        publishedAtIso: lookup.dist.published_at || lookupPublishTimeFromTimesCache(timesCache, ent.name, ent.version),
      });

      totalPackages += 1;
      repoPackages += 1;

      if (ent.missing_integrity) {
        missingIntegrityCount += 1;
        repoMissingIntegrity += 1;
        missingIntegrity.push({
          repo,
          lockfile: ent.lockfile,
          package: ent.name,
          version: ent.version,
          registry_integrity: verified.registry_integrity,
          severity: 'high',
        });
      }

      if (!verified.integrity_match) {
        integrityMismatches += 1;
        integrityMismatch.push({
          repo,
          lockfile: ent.lockfile,
          package: ent.name,
          version: ent.version,
          lockfile_integrity: verified.lockfile_integrity,
          registry_integrity: verified.registry_integrity,
          severity: 'high',
        });
      }

      if (verified.signature_status === 'verified') {
        verifiedSignatures += 1;
        repoVerified += 1;
        if (verified.integrity_match && !ent.missing_integrity) {
          verifiedParents.set(`${ent.lockfile}\0${ent.name}@${ent.version}`, lookup.dist);
          verifiedByRepoKey.set(repoKey, lookup.dist);
        }
      } else if (verified.signature_status === 'invalid') {
        invalidSignatures += 1;
        repoInvalid += 1;
        invalid.push({
          repo,
          lockfile: ent.lockfile,
          package: ent.name,
          version: ent.version,
          keyid: verified.signature_keyid,
          key_status: verified.key_status,
          reason: verified.signature_reason,
          severity: 'critical',
        });
      } else if (verified.signature_status === 'unknown_key') {
        unknownKeySignatures += 1;
        repoUnknownKey += 1;
        repoInvalid += 1;
        invalid.push({
          repo,
          lockfile: ent.lockfile,
          package: ent.name,
          version: ent.version,
          keyid: verified.signature_keyid,
          reason: verified.signature_reason,
          severity: 'high',
        });
      } else {
        missingSignatures += 1;
        repoMissing += 1;
        missing.push({
          repo,
          lockfile: ent.lockfile,
          package: ent.name,
          version: ent.version,
        });
      }

      if (verified.slsa_provenance) {
        slsaAttestedCount += 1;
        repoSlsa += 1;
      }
    }

    // Verify nested bundled entries against their enclosing verified parent's live registry manifest
    for (const ent of deferredBundled) {
      const b = ent.bundled_under;
      const repoKey = JSON.stringify([
        ent.name,
        ent.version,
        '',
        '',
        false,
        '',
        `${ent.lockfile}\0${b.parent_name}@${b.parent_version}:${b.bundled_root}`,
      ]);
      if (repoSeen.has(repoKey)) continue;
      repoSeen.add(repoKey);

      const parentDist = verifiedParents.get(`${ent.lockfile}\0${b.parent_name}@${b.parent_version}`);
      if (parentRegistryCoversBundle(parentDist, b.bundled_root)) {
        continue;
      }

      totalPackages += 1;
      repoPackages += 1;
      missingIntegrityCount += 1;
      repoMissingIntegrity += 1;
      missingIntegrity.push({
        repo,
        lockfile: ent.lockfile,
        package: ent.name,
        version: ent.version || 'unknown',
        reason: `unverified_bundled_dependency:${b.parent_name}@${b.parent_version}:${b.bundled_root}`,
        severity: 'high',
      });
    }

    byRepo[repo] = {
      lockfiles,
      packages: repoPackages,
      verified: repoVerified,
      invalid: repoInvalid,
      unknown_key: repoUnknownKey,
      missing: repoMissing,
      untrusted_host: repoUntrustedHost,
      missing_integrity: repoMissingIntegrity,
      first_party_pinned: repoFirstPartyPinned,
      slsa_attested: repoSlsa,
      slsa_attestation_advertised: repoSlsa,
      slsa_coverage_pct: repoPackages > 0 ? Number(((repoSlsa / repoPackages) * 100).toFixed(2)) : 0,
    };
  }

  return {
    audited_at_utc: new Date(nowMs).toISOString(),
    repos_checked: repos.length,
    lockfiles_checked: lockfilesChecked,
    unique_package_versions: uniqueList.length,
    cache_hits: cacheHits,
    network_fetches: networkFetches,
    total_packages: totalPackages,
    verified_signatures: verifiedSignatures,
    invalid_signatures: invalidSignatures,
    missing_signatures: missingSignatures,
    unknown_key_signatures: unknownKeySignatures,
    integrity_mismatches: integrityMismatches,
    untrusted_host_count: untrustedHostCount,
    missing_integrity_count: missingIntegrityCount,
    first_party_pinned_count: firstPartyPinnedCount,
    slsa_attested_count: slsaAttestedCount,
    slsa_attestation_advertised: slsaAttestedCount,
    slsa_coverage_pct: totalPackages > 0 ? Number(((slsaAttestedCount / totalPackages) * 100).toFixed(2)) : 0,
    slsa_note: SLSA_DISCLOSURE_NOTE,
    invalid,
    missing,
    integrity_mismatch: integrityMismatch,
    untrusted_hosts: untrustedHost,
    untrusted_host: untrustedHost,
    missing_integrity: missingIntegrity,
    first_party_pinned: firstPartyPinned,
    errors,
    by_repo: byRepo,
  };
}

/**
 * Determine fail-closed CLI exit code for an audit report.
 */
export function computeAuditExitCode(report) {
  if (!report) return 1;
  if (
    report.invalid_signatures > 0 ||
    report.unknown_key_signatures > 0 ||
    report.integrity_mismatches > 0 ||
    report.missing_signatures > 0 ||
    report.untrusted_host_count > 0 ||
    report.missing_integrity_count > 0 ||
    (Array.isArray(report.errors) && report.errors.length > 0) ||
    (report.lockfiles_checked > 0 && report.total_packages === 0)
  ) {
    return 1;
  }
  return 0;
}

export function parseCliArgs(argv) {
  const opts = {
    all: false,
    repos: [],
    out: '',
    json: false,
    maxConcurrency: DEFAULT_MAX_CONCURRENCY,
    cachePath: DEFAULT_CACHE_PATH,
    useCache: true,
    swarmDir: DEFAULT_SWARM_DIR,
    help: false,
  };

  const requireValue = (flag, idx) => {
    if (idx + 1 >= argv.length) throw new Error(`Missing value for ${flag}`);
    return argv[idx + 1];
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--all') {
      opts.all = true;
    } else if (arg === '--repo') {
      opts.repos.push(requireValue(arg, i).trim());
      i += 1;
    } else if (arg === '--repos') {
      const list = requireValue(arg, i)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      opts.repos.push(...list);
      i += 1;
    } else if (arg === '--out') {
      opts.out = requireValue(arg, i);
      i += 1;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--max-concurrency') {
      const raw = requireValue(arg, i).trim();
      if (!/^\d+$/.test(raw) || Number.parseInt(raw, 10) < 1) {
        throw new Error(`Invalid --max-concurrency: ${raw}`);
      }
      opts.maxConcurrency = Number.parseInt(raw, 10);
      i += 1;
    } else if (arg === '--cache') {
      opts.cachePath = requireValue(arg, i);
      i += 1;
    } else if (arg === '--no-cache') {
      opts.useCache = false;
    } else if (arg === '--swarm-dir') {
      opts.swarmDir = requireValue(arg, i);
      i += 1;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return opts;
}

function formatHumanSummary(report) {
  const lines = [
    `npm Provenance & ECDSA Audit (${report.audited_at_utc})`,
    `  Repos checked: ${report.repos_checked} | Lockfiles: ${report.lockfiles_checked} | Total packages: ${report.total_packages}`,
    `  Signatures: verified=${report.verified_signatures}, invalid=${report.invalid_signatures}, unknown_key=${report.unknown_key_signatures}, missing=${report.missing_signatures}`,
    `  Integrity mismatches: ${report.integrity_mismatches} | Missing integrity: ${report.missing_integrity_count} | Untrusted hosts: ${report.untrusted_host_count}`,
    `  SLSA provenance advertised: ${report.slsa_attestation_advertised}/${report.total_packages} (${report.slsa_coverage_pct}%) (${SLSA_DISCLOSURE_NOTE})`,
    `  Errors: ${report.errors.length} | Cache: hits=${report.cache_hits}, fetched=${report.network_fetches}`,
  ];
  for (const [repo, stats] of Object.entries(report.by_repo)) {
    lines.push(
      `  - ${repo}: lockfiles=${stats.lockfiles}, pkgs=${stats.packages}, verified=${stats.verified}, invalid=${stats.invalid}, unknown_key=${stats.unknown_key}, missing=${stats.missing}, untrusted=${stats.untrusted_host}, slsa_advertised=${stats.slsa_attestation_advertised} (${stats.slsa_coverage_pct}%)`,
    );
  }
  return `${lines.join('\n')}\n`;
}

export async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`ERROR: ${err.message}\n`);
    return 2;
  }

  if (opts.help) {
    process.stdout.write(
      [
        'Usage: node npm-provenance-audit.mjs [options]',
        '',
        'Options:',
        '  --all                     Audit all fleet repos from repo-registry.py',
        '  --repo <name>             Audit a single repo (repeatable)',
        '  --repos <r1,r2,...>       Audit comma-separated list of repos',
        '  --out <json_path>         Atomically write JSON report to path',
        '  --json                    Print JSON report to stdout',
        `  --max-concurrency <n>     Bounded concurrent npm fetches (default: ${DEFAULT_MAX_CONCURRENCY})`,
        '  --cache <path>            Disk cache path (default: .npm-provenance-cache.json)',
        '  --no-cache                Disable disk cache',
        `  --swarm-dir <dir>         Swarm git mirrors root (default: ${DEFAULT_SWARM_DIR})`,
        '  -h, --help                Show help',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const repos = opts.all
    ? loadFleetReposList()
    : [...new Set(opts.repos.filter(Boolean))];

  if (repos.length === 0) {
    process.stderr.write('ERROR: Specify --all, --repo <name>, or --repos <r1,r2>\n');
    return 2;
  }

  const report = await auditRepos(repos, {
    swarmDir: opts.swarmDir,
    cachePath: opts.cachePath,
    useCache: opts.useCache,
    maxConcurrency: opts.maxConcurrency,
  });

  if (opts.out) {
    atomicWriteJson(path.resolve(opts.out), report);
  }

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(formatHumanSummary(report));
  }

  return computeAuditExitCode(report);
}

function isMainModule() {
  if (typeof process.argv[1] !== 'string' || !process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  }
}

if (isMainModule()) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`FATAL: ${err?.stack || err}\n`);
      process.exitCode = 1;
    },
  );
}
