#!/usr/bin/env node
/**
 * Fleet Dependency Admission Gate (standalone, zero external npm dependencies, Node 24+ ESM).
 *
 * Admission checks against base ref vs head (git ref or WORKTREE):
 *   1. Dependency budget ceiling (direct deps + resolved lockfile entries)
 *   2. Lockfile integrity (lockfileVersion 2|3, non-bundled npm integrity required, registry tarball path/name/version verification, strict allowlist pnpm YAML + snapshots + entry identity validation, bare-CR & symlink rejection, unsupported lockfiles, `.npmrc` env-key/registry checks)
 *   3. Zero newly introduced install-script packages (npm `hasInstallScript` truthiness & embedded `scripts`, pnpm `onlyBuiltDependencies` / `allowBuilds: true` / `onlyBuiltDependenciesFile` / `dangerouslyAllowAllBuilds` / `configDependencies` / `neverBuiltDependencies`, `.npmrc` `dangerously-allow-all-builds`)
 *   4. Zero retired packages (root + workspace manifests, including `peerDependencies` and `npm:` aliases)
 *   5. 48-hour npm registry soak gate for newly added/changed lockfile (pkg, version) pairs
 *   6. OSV vulnerability batch gate (https://api.osv.dev/v1/querybatch, with pagination) for newly added/changed lockfile pairs
 *   7. Cryptographic ECDSA signature + integrity + SLSA provenance regression gate for newly added/changed lockfile pairs
 *   8. Optional Fleet BOM alignment check (--bom <path>, advisory warning unless --enforce-bom)
 *
 * Modes:
 *   --mode observe (default): reports findings & writes $GITHUB_STEP_SUMMARY, always exits 0
 *   --mode enforce: exits 1 if any blocking finding (or network lookup failure) occurs, 0 otherwise
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import {
  detectProvenanceRegression,
  encodeNpmPackagePath,
  loadNpmRegistryKeys,
  verifyPackageProvenance,
} from './npm-provenance-audit.mjs';

export const DEFAULT_RETIRED_PACKAGES = Object.freeze([
  'tsx',
  'recharts',
  'eslint-config-next',
  'sanitize-html',
  'framer-motion',
  'web-push',
  'jszip',
  'hast-util-to-html',
  'mdast-util-from-markdown',
  'unified',
  'workbox-build',
  'react-force-graph-2d',
  '@uiw/react-md-editor',
  'date-fns',
  'next-mdx-remote',
  'file-type',
  'pino-pretty',
  'uuid',
  'dotenv',
  'turndown',
  'canvas-confetti',
  'shadcn',
  'react-is',
  'winston',
  'lodash',
  'moment',
  'axios',
  'node-fetch',
]);

// Optional caller-configured cryptographically verified first-party package exception (disabled by default)
const VALID_NPM_PKG_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const VALID_GH_REPO_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/;

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function buildFirstPartyConfig(pkg, repo) {
  const cleanPkg = String(pkg || '').trim();
  const cleanRepo = String(repo || '').trim();
  if (!cleanPkg && !cleanRepo) return null;
  if (!cleanPkg || !cleanRepo) {
    throw new Error('Both --first-party-pkg and --first-party-repo must be provided together');
  }
  if (!VALID_NPM_PKG_RE.test(cleanPkg)) {
    throw new Error(`Invalid --first-party-pkg: ${cleanPkg}`);
  }
  if (!VALID_GH_REPO_RE.test(cleanRepo)) {
    throw new Error(`Invalid --first-party-repo: ${cleanRepo} (expected owner/repo)`);
  }
  const repoName = cleanRepo.split('/')[1];
  const pkgSlug = cleanPkg.replace(/^@/, '').replace('/', '-');
  const escRepo = escapeRegExp(cleanRepo);
  const escRepoName = escapeRegExp(repoName);
  const escPkgSlug = escapeRegExp(pkgSlug);
  return Object.freeze({
    pkg: cleanPkg,
    repo: cleanRepo,
    tarballRe: new RegExp(`^(?:file:)?(vendor/${escRepoName}/${escPkgSlug}-(\\d+\\.\\d+\\.\\d+)\\.tgz)$`),
    fileTarballRe: new RegExp(`^file:(vendor/${escRepoName}/${escPkgSlug}-(\\d+\\.\\d+\\.\\d+)\\.tgz)$`),
    pinnedGitRe: new RegExp(
      `^(?:github:|git\\+ssh://git@github\\.com/|ssh://git@github\\.com/|git\\+https://github\\.com/|https://github\\.com/)${escRepo}(?:\\.git)?#([0-9a-f]{40})$`,
    ),
    codeloadRe: new RegExp(`^https://codeload\\.github\\.com/${escRepo}/tar\\.gz/([0-9a-f]{40})$`),
    gitRepoRe: new RegExp(
      `^(?:https://github\\.com/|git\\+https://github\\.com/|git\\+ssh://git@github\\.com/|ssh://git@github\\.com/|git@github\\.com:)${escRepo}(?:\\.git)?$`,
    ),
  });
}
const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const SHA512_SRI_RE = /^sha512-[A-Za-z0-9+/]{86}==$/;
const PLAIN_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const FIRST_PARTY_TARBALL_MAX_UNPACKED_BYTES = 10 * 1024 * 1024;
const FIRST_PARTY_TARBALL_PATH_RE = /^package\/(?:dist(?:\/.*)?|package\.json|README\.md)$/;
const FIRST_PARTY_FORBIDDEN_SCRIPTS = Object.freeze([
  'preinstall',
  'install',
  'postinstall',
  'preuninstall',
  'uninstall',
  'postuninstall',
  'preprepare',
  'prepare',
  'postprepare',
  'prepack',
  'postpack',
]);
const TAR_BLOCK = 512;

export const DEFAULT_MIN_AGE_HOURS = 48;
export const DEFAULT_CONCURRENCY = 8;
export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_RETRIES = 1;
export const DEFAULT_RETRY_DELAY_MS = 200;
const OSV_BATCH_SIZE = 500;
const OSV_MAX_PAGES = 10;

// Only registries whose tarballs correspond to public npmjs metadata (npm.pkg.github.com is intentionally excluded)
const ALLOWED_NPM_REGISTRY_HOSTS = Object.freeze(new Set(['registry.npmjs.org', 'registry.yarnpkg.com']));

const UNSUPPORTED_LOCKFILE_BASENAMES = Object.freeze(
  new Set(['npm-shrinkwrap.json', 'yarn.lock', 'bun.lock', 'bun.lockb']),
);

const SECURITY_RELEVANT_BASENAMES = Object.freeze(
  new Set([
    'package.json',
    'package-lock.json',
    'pnpm-lock.yaml',
    'pnpm-workspace.yaml',
    '.npmrc',
    'npm-shrinkwrap.json',
    'yarn.lock',
    'bun.lock',
    'bun.lockb',
    'Cargo.toml',
    'Cargo.lock',
    'pyproject.toml',
    'uv.lock',
    'go.mod',
    'go.sum',
  ]),
);

// Whole-segment budget exclusion tokens (never substring-matched, so e.g. apps/latest/ or apps/contest/ are NOT skipped)
const BUDGET_IGNORED_SEGMENTS = Object.freeze(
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

const NATIVE_PLATFORM_FAMILY_PATTERNS = Object.freeze([
  ['@oxlint/binding-*', /^@oxlint\/binding-/],
  ['@typescript/native-*', /^@typescript\/native-(?:darwin|linux|win32)-/],
  ['@tailwindcss/oxide-*', /^@tailwindcss\/oxide-(?:android|darwin|freebsd|linux|win32)-/],
  ['@img/sharp-*', /^@img\/sharp-(?:libvips-)?(?:darwin|linux|linuxmusl|wasm32|win32)-/],
  ['@next/swc-*', /^@next\/swc-(?:darwin|linux|win32)-/],
  ['@next/safe-image-optimization-*', /^@next\/safe-image-optimization-(?:darwin|linux|win32)-/],
  ['lightningcss-*', /^lightningcss-(?:android|darwin|freebsd|linux|win32)-/],
  ['@swc/core-*', /^@swc\/core-(?:darwin|freebsd|linux|win32)-/],
  ['@ast-grep/cli-*', /^@ast-grep\/cli-(?:darwin|linux|win32)-/],
  ['@supabase/cli-*', /^@supabase\/cli-(?:darwin|linux|win32)-/],
  ['@esbuild/*', /^@esbuild\/(?:aix|android|darwin|freebsd|linux|netbsd|openbsd|sunos|win32)-/],
  ['@rollup/rollup-*', /^@rollup\/rollup-(?:android|darwin|freebsd|linux|openharmony|win32)-/],
  ['@biomejs/cli-*', /^@biomejs\/cli-(?:darwin|linux|win32)-/],
  ['@parcel/watcher-*', /^@parcel\/watcher-(?:darwin|freebsd|linux|win32)-/],
  ['@turbo/*', /^@turbo\/(?:darwin|linux|windows)-/],
  ['@oxc-parser/binding-*', /^@oxc-parser\/binding-/],
  ['@oxc-resolver/binding-*', /^@oxc-resolver\/binding-/],
  ['@unrs/resolver-binding-*', /^@unrs\/resolver-binding-/],
]);

// Strict allowlists for pnpm-lock.yaml `packages:` & `snapshots:` parsing
const ALLOWED_RESOLUTION_KEYS = Object.freeze(
  new Set(['integrity', 'tarball', 'commit', 'repo', 'type', 'directory', 'path']),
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
  ]),
);

const PNPM_SUB_MAP_PROPS = Object.freeze(
  new Set(['peerDependencies', 'peerDependenciesMeta', 'engines', 'dependencies', 'optionalDependencies']),
);

const PNPM_SUB_LIST_PROPS = Object.freeze(
  new Set(['os', 'cpu', 'libc', 'bundledDependencies', 'transitivePeerDependencies']),
);

const ALLOWED_PNPM_SNAPSHOT_PROPS = Object.freeze(
  new Set(['dependencies', 'optionalDependencies', 'transitivePeerDependencies', 'optional']),
);

const FORBIDDEN_PNPM_SNAPSHOT_PROPS = Object.freeze(new Set(['resolution', 'name', 'version', 'id']));

const PLAIN_COL0_KEY_RE = /^([A-Za-z][A-Za-z0-9_-]*):(.*)$/;
const GO_REQUIRE_LINE_RE = /^\s*([a-zA-Z0-9._/-]+\.[a-zA-Z0-9._/-]+)\s+v\d+/;
const BARE_CR_RE = /\r(?!\n)/;
const NON_ASCII_WS_RE = /[\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000\uFEFF]/;

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function isNonNegInt(val) {
  return typeof val === 'number' && Number.isInteger(val) && val >= 0;
}

function sha256Hex(data) {
  if (Buffer.isBuffer(data)) {
    return createHash('sha256').update(data).digest('hex');
  }
  return createHash('sha256').update(String(data ?? ''), 'utf8').digest('hex');
}

export function sanitizeText(value) {
  return String(value ?? '')
    .replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1f\x7f-\x9f]/g, '');
}

export function normalizeRelPath(relPath) {
  let norm = String(relPath || '').replace(/\\/g, '/');
  while (norm.startsWith('./')) {
    norm = norm.slice(2);
  }
  return norm.replace(/^\/+/, '');
}

function pathSegments(relPath) {
  return normalizeRelPath(relPath).toLowerCase().split('/').filter(Boolean);
}

export function isAlwaysSkippedPath(relPath) {
  const segs = pathSegments(relPath);
  return segs.includes('node_modules') || segs.includes('.git');
}

export function isIgnoredPath(relPath) {
  const norm = normalizeRelPath(relPath).toLowerCase();
  const segs = norm.split('/').filter(Boolean);
  if (segs.some((seg) => BUDGET_IGNORED_SEGMENTS.has(seg))) return true;
  if (norm.startsWith('docs/agent-runs/') || norm.includes('/docs/agent-runs/')) return true;
  return false;
}

export function isIsolatedToolPath(relPath) {
  const segs = pathSegments(relPath);
  return segs.length > 0 && segs[0] === 'tools';
}

export function nativePlatformFamily(pkgName, isOptional = true) {
  if (!isOptional || !pkgName) return null;
  for (const [fam, pat] of NATIVE_PLATFORM_FAMILY_PATTERNS) {
    if (pat.test(pkgName)) return fam;
  }
  return null;
}

function versionFamilyKey(verStr) {
  const m = /^(\d+)\.(\d+)\./.exec(String(verStr || ''));
  if (!m) return '0';
  return m[1] === '0' ? `0.${m[2]}` : m[1];
}

function isNonRegistryRefString(val) {
  const s = String(val || '').trim().toLowerCase();
  if (!s) return false;
  return (
    s.startsWith('file:') ||
    s.startsWith('link:') ||
    s.startsWith('workspace:') ||
    s.startsWith('http://') ||
    s.startsWith('https://') ||
    s.startsWith('git+') ||
    s.startsWith('git://') ||
    s.startsWith('git@') ||
    s.startsWith('ssh://') ||
    s.startsWith('github.com/') ||
    s.startsWith('github:') ||
    s.startsWith('gitlab:') ||
    s.startsWith('bitbucket:')
  );
}

function isRegistryVersion(version) {
  if (!version || typeof version !== 'string') return false;
  const v = version.trim();
  if (!v) return false;
  return !isNonRegistryRefString(v);
}

function isAllowedRegistryBaseUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  if (parsed.username || parsed.password || parsed.port || parsed.search || parsed.hash) return false;
  if (!ALLOWED_NPM_REGISTRY_HOSTS.has(parsed.hostname.toLowerCase())) return false;
  return parsed.pathname === '/' || parsed.pathname === '';
}

/**
 * Strictly verify that a registry tarball URL is HTTPS on an allowed public npm registry
 * (registry.npmjs.org or registry.yarnpkg.com) and its path matches
 * `/<expectedName>/-/<unscopedBasename>-<expectedVersion>.tgz` (accepting URL-encoded `%2f` for scopes).
 */
export function verifyRegistryTarballUrl(rawUrl, expectedName, expectedVersion) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { ok: false, reason: 'missing_resolved_url' };
  }
  if (!expectedName || !expectedVersion) {
    return { ok: false, reason: 'missing_name_or_version' };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: `invalid_resolved_url:${rawUrl}` };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, reason: `non_https_resolved:${rawUrl}` };
  }
  if (parsed.username || parsed.password || parsed.port || parsed.search || parsed.hash) {
    return { ok: false, reason: `unexpected_url_components:${rawUrl}` };
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_NPM_REGISTRY_HOSTS.has(host)) {
    return { ok: false, reason: `disallowed_registry_host:${host}` };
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
    return { ok: false, reason: `malformed_url_encoding:${parsed.pathname}` };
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

export function countNpmLockPackages(rawJson, { collapseNativeStubs = true } = {}) {
  let data;
  try {
    data = JSON.parse(rawJson);
  } catch (err) {
    return { count: 0, error: `npm_lock_parse_error:${err.message}` };
  }
  if (!isPlainObject(data)) {
    return { count: 0, error: 'npm_lock_root_not_dict' };
  }
  if (isPlainObject(data.packages)) {
    let count = 0;
    const seenFams = new Set();
    for (const [k, v] of Object.entries(data.packages)) {
      if (!k || !isPlainObject(v) || v.link) continue;
      if (collapseNativeStubs) {
        const nmIdx = k.lastIndexOf('node_modules/');
        const pkgName = nmIdx >= 0 ? k.slice(nmIdx + 'node_modules/'.length) : k;
        const isOpt = Boolean(v.optional);
        const fam = nativePlatformFamily(pkgName, isOpt);
        if (fam) {
          const famKey = `${fam}@${versionFamilyKey(v.version)}`;
          if (!seenFams.has(famKey)) {
            seenFams.add(famKey);
            count += 1;
          }
          continue;
        }
      }
      count += 1;
    }
    return { count, error: null };
  }
  if (isPlainObject(data.dependencies)) {
    return { count: Object.keys(data.dependencies).length, error: null };
  }
  return { count: 0, error: 'npm_lock_missing_packages' };
}

function isQuoteOpenPos(str, idx) {
  return idx === 0 || /[ \t:,\[{-]/.test(str[idx - 1]);
}

function scanQuotedEnd(str, startIdx) {
  const quote = str[startIdx];
  for (let i = startIdx + 1; i < str.length; i += 1) {
    const ch = str[i];
    if (quote === "'") {
      if (ch === "'") {
        if (str[i + 1] === "'") {
          i += 1;
        } else {
          return i;
        }
      }
    } else {
      if (ch === '\\') {
        if (i + 1 >= str.length) return -1;
        i += 1; // 2-character escape pair inside double quotes
        continue;
      }
      if (ch === '"') {
        return i;
      }
    }
  }
  return -1;
}

function validateFlowFragment(str, { checkBrackets = false } = {}) {
  let inSingle = false;
  let inDouble = false;
  let tokenHasContent = false;
  let justClosedQuote = false;
  let curlyDepth = 0;
  let squareDepth = 0;

  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];

    if (inSingle) {
      if (ch === "'") {
        if (str[i + 1] === "'") {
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
        if (i + 1 >= str.length) return 'line_spanning_quote_forbidden';
        i += 1; // 2-character escape pair
        continue;
      }
      if (ch === '"') {
        inDouble = false;
        justClosedQuote = true;
      }
      continue;
    }

    if (NON_ASCII_WS_RE.test(ch)) {
      return 'non_ascii_whitespace_forbidden';
    }

    if (ch === '#' && (i === 0 || /[ \t]/.test(str[i - 1]))) {
      break;
    }

    if (justClosedQuote) {
      if (ch === ' ' || ch === '\t') continue;
      if (ch === ',' || ch === ':' || ch === ']' || ch === '}') {
        justClosedQuote = false;
        if (ch === '}') curlyDepth -= 1;
        else if (ch === ']') squareDepth -= 1;
        if (checkBrackets && (curlyDepth < 0 || squareDepth < 0)) {
          return 'unbalanced_flow_brackets';
        }
        tokenHasContent = false;
        continue;
      }
      return 'trailing_chars_after_quoted_flow_token';
    }

    if (ch === ' ' || ch === '\t') {
      // Do NOT reset tokenHasContent on spaces — plain flow scalars can contain spaces, so `x "` MUST fail!
      continue;
    }

    if (ch === "'" || ch === '"') {
      if (tokenHasContent) {
        return 'misplaced_quote_in_flow_token';
      }
      if (ch === "'") inSingle = true;
      else inDouble = true;
      tokenHasContent = true;
      continue;
    }

    if (ch === '{') {
      curlyDepth += 1;
      tokenHasContent = false;
      continue;
    }
    if (ch === '}') {
      curlyDepth -= 1;
      if (checkBrackets && curlyDepth < 0) return 'unbalanced_flow_brackets';
      tokenHasContent = false;
      continue;
    }
    if (ch === '[') {
      squareDepth += 1;
      tokenHasContent = false;
      continue;
    }
    if (ch === ']') {
      squareDepth -= 1;
      if (checkBrackets && squareDepth < 0) return 'unbalanced_flow_brackets';
      tokenHasContent = false;
      continue;
    }
    if (ch === ',') {
      tokenHasContent = false;
      continue;
    }
    if (ch === ':') {
      const next = str[i + 1] || '';
      if (next === '' || next === ' ' || next === '\t' || next === ',' || next === '}' || next === ']') {
        tokenHasContent = false;
        continue;
      }
    }

    tokenHasContent = true;
  }

  if (inSingle || inDouble) {
    return 'line_spanning_quote_forbidden';
  }
  if (checkBrackets && (curlyDepth !== 0 || squareDepth !== 0)) {
    return 'unbalanced_flow_brackets';
  }
  return null;
}

function validateYamlValue(valStr, { checkBrackets = false } = {}) {
  if (!valStr || valStr[0] === '#') return null;

  if (valStr[0] === '{' || valStr[0] === '[') {
    return validateFlowFragment(valStr, { checkBrackets });
  }

  if (valStr[0] === "'" || valStr[0] === '"') {
    const endIdx = scanQuotedEnd(valStr, 0);
    if (endIdx < 0) {
      return 'line_spanning_quote_forbidden';
    }
    for (let i = endIdx + 1; i < valStr.length; i += 1) {
      const ch = valStr[i];
      if (ch === ' ' || ch === '\t') continue;
      if (ch === '#' && /[ \t]/.test(valStr[i - 1])) break;
      if (NON_ASCII_WS_RE.test(ch)) return 'non_ascii_whitespace_forbidden';
      return 'trailing_chars_after_quoted_scalar';
    }
    return null;
  }

  // Plain scalar (e.g. `deprecated: rock 'n roll`): quotes never open mid-scalar; reject non-ASCII whitespace only
  for (let i = 0; i < valStr.length; i += 1) {
    const ch = valStr[i];
    if (ch === '#' && i > 0 && /[ \t]/.test(valStr[i - 1])) break;
    if (NON_ASCII_WS_RE.test(ch)) return 'non_ascii_whitespace_forbidden';
  }
  return null;
}

/**
 * Real left-to-right token-start YAML line validator (runs BEFORE comment stripping).
 * - Rejects tab indentation & non-ASCII whitespace outside quotes (e.g. NBSP before `#`).
 * - In flow context (`{...}`, `[...]`, or active multi-line flow continuations), enforces quote-only-at-token-start,
 *   2-char `\\` escape pairs, and (when `checkBrackets=true`) balanced brackets per line.
 * - In block scalar values, opens quotes ONLY when the value starts with `'`/`"` (so `deprecated: rock 'n roll` passes,
 *   while unclosed `deprecated: "` fails closed).
 */
function validateYamlLineSyntax(rawLine, { checkBrackets = false, inFlowContinuation = false } = {}) {
  if (/^ *\t/.test(rawLine)) {
    return 'yaml_tab_indentation_forbidden';
  }
  if (inFlowContinuation) {
    return validateFlowFragment(rawLine, { checkBrackets });
  }

  // Scan leading ASCII spaces; reject leading non-ASCII whitespace
  let pos = 0;
  while (pos < rawLine.length && rawLine[pos] === ' ') {
    pos += 1;
  }
  if (pos >= rawLine.length) return null;
  if (NON_ASCII_WS_RE.test(rawLine[pos])) {
    return 'non_ascii_whitespace_forbidden';
  }
  if (rawLine[pos] === '#') return null;

  // Root flow line (`{...}` or `[...]`)
  if (rawLine[pos] === '{' || rawLine[pos] === '[') {
    return validateFlowFragment(rawLine.slice(pos), { checkBrackets });
  }

  // Reject explicit YAML mapping key indicator (`?`) at root or nested inside a sequence (`- ? "`, `- - ? "`)
  if (rawLine[pos] === '?' && (pos + 1 === rawLine.length || rawLine[pos + 1] === ' ' || rawLine[pos + 1] === '\t')) {
    return 'yaml_explicit_key_forbidden';
  }

  // Sequence item (`- <value>` or bare `-`): recurse so nested `- x: "` and `- - "` fail closed
  if (rawLine[pos] === '-' && (pos + 1 === rawLine.length || rawLine[pos + 1] === ' ' || rawLine[pos + 1] === '\t')) {
    let vPos = pos + 1;
    while (vPos < rawLine.length && (rawLine[vPos] === ' ' || rawLine[vPos] === '\t')) {
      vPos += 1;
    }
    if (vPos >= rawLine.length) return null;
    if (NON_ASCII_WS_RE.test(rawLine[vPos])) {
      return 'non_ascii_whitespace_forbidden';
    }
    return validateYamlLineSyntax(rawLine.slice(vPos), { checkBrackets });
  }

  // Quoted mapping key (`"key": <value>` or `'key': <value>`)
  if (rawLine[pos] === "'" || rawLine[pos] === '"') {
    const endIdx = scanQuotedEnd(rawLine, pos);
    if (endIdx < 0) {
      return 'line_spanning_quote_forbidden';
    }
    let after = endIdx + 1;
    while (after < rawLine.length && (rawLine[after] === ' ' || rawLine[after] === '\t')) {
      after += 1;
    }
    if (after >= rawLine.length || (rawLine[after] === '#' && /[ \t]/.test(rawLine[after - 1]))) {
      return null;
    }
    if (NON_ASCII_WS_RE.test(rawLine[after])) {
      return 'non_ascii_whitespace_forbidden';
    }
    if (rawLine[after] === ':') {
      let vPos = after + 1;
      while (vPos < rawLine.length && (rawLine[vPos] === ' ' || rawLine[vPos] === '\t')) {
        vPos += 1;
      }
      if (vPos < rawLine.length && NON_ASCII_WS_RE.test(rawLine[vPos])) {
        return 'non_ascii_whitespace_forbidden';
      }
      return validateYamlValue(rawLine.slice(vPos), { checkBrackets });
    }
    return 'trailing_chars_after_quoted_scalar';
  }

  // Plain mapping key (`key: <value>`) or plain line (`---`, `true`, etc.)
  for (let i = pos; i < rawLine.length; i += 1) {
    const ch = rawLine[i];
    if (NON_ASCII_WS_RE.test(ch)) {
      return 'non_ascii_whitespace_forbidden';
    }
    if (ch === '#' && i > pos && /[ \t]/.test(rawLine[i - 1])) {
      return null;
    }
    if (ch === ':' && (i + 1 === rawLine.length || rawLine[i + 1] === ' ' || rawLine[i + 1] === '\t')) {
      let vPos = i + 1;
      while (vPos < rawLine.length && (rawLine[vPos] === ' ' || rawLine[vPos] === '\t')) {
        vPos += 1;
      }
      if (vPos < rawLine.length && NON_ASCII_WS_RE.test(rawLine[vPos])) {
        return 'non_ascii_whitespace_forbidden';
      }
      return validateYamlValue(rawLine.slice(vPos), { checkBrackets });
    }
  }
  return null;
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  let inFlow = false;
  let flowDepth = 0;
  let seenColon = false;
  let plainScalarValue = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1; // 2-char escape pair
        continue;
      }
      if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === '#' && (i === 0 || /[ \t]/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
    if (plainScalarValue) continue;

    if (ch === '{' || ch === '[') {
      inFlow = true;
      flowDepth += 1;
      continue;
    }
    if (inFlow && (ch === '}' || ch === ']')) {
      flowDepth = Math.max(0, flowDepth - 1);
      if (flowDepth === 0) inFlow = false;
      continue;
    }
    if (!inFlow && !seenColon && ch === ':' && (i + 1 === line.length || /[ \t]/.test(line[i + 1]))) {
      seenColon = true;
      let vPos = i + 1;
      while (vPos < line.length && (line[vPos] === ' ' || line[vPos] === '\t')) vPos += 1;
      if (vPos < line.length && line[vPos] !== "'" && line[vPos] !== '"' && line[vPos] !== '{' && line[vPos] !== '[' && line[vPos] !== '#') {
        plainScalarValue = true;
      }
      continue;
    }
    if (ch === "'" && isQuoteOpenPos(line, i)) {
      inSingle = true;
    } else if (ch === '"' && isQuoteOpenPos(line, i)) {
      inDouble = true;
    }
  }
  return line;
}

function hasDoubleQuoteEscape(raw) {
  const s = String(raw || '').trim();
  return s.startsWith('"') && s.endsWith('"') && s.slice(1, -1).includes('\\');
}

function hasMisplacedQuotes(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  if (s.startsWith('"')) {
    if (s.length < 2 || !s.endsWith('"')) return true;
    const inner = s.slice(1, -1);
    return inner.includes('"');
  }
  if (s.startsWith("'")) {
    if (s.length < 2 || !s.endsWith("'")) return true;
    const inner = s.slice(1, -1);
    return inner.includes("'");
  }
  return s.includes('"') || s.includes("'");
}

function unquoteYamlScalar(raw) {
  const s = String(raw || '').trim();
  if (s.length >= 2) {
    if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
      return s.slice(1, -1).trim();
    }
  }
  return s;
}

/**
 * Scan a comment-stripped YAML line outside quotes for forbidden advanced YAML constructs:
 * directives (`%`), explicit keys (`?`), merge keys (`<<:`), anchors (`&`), aliases (`*`), and tags (`!`).
 */
function findForbiddenYamlConstruct(cleanedLine) {
  const trimmed = cleanedLine.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('%')) return 'yaml_directive_forbidden';
  if (/^\?(?:\s|$)/.test(trimmed)) return 'yaml_explicit_key_forbidden';

  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < cleanedLine.length; i += 1) {
    const ch = cleanedLine[i];
    if (inSingle) {
      if (ch === "'") {
        if (cleanedLine[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1; // 2-char escape pair
        continue;
      }
      if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'" && isQuoteOpenPos(cleanedLine, i)) {
      inSingle = true;
      continue;
    }
    if (ch === '"' && isQuoteOpenPos(cleanedLine, i)) {
      inDouble = true;
      continue;
    }

    if (ch === '<' && cleanedLine[i + 1] === '<') {
      const prev = i === 0 ? ' ' : cleanedLine[i - 1];
      const next = cleanedLine[i + 2] || '';
      if (/[ \t{,]/.test(prev) && (next === ':' || /[ \t]/.test(next))) {
        return 'yaml_merge_key_forbidden';
      }
    }
    if (ch === '&' || ch === '*' || ch === '!') {
      const prev = i === 0 ? ' ' : cleanedLine[i - 1];
      const isTokenStart =
        i === 0 ||
        /[ \t,\[{]/.test(prev) ||
        (prev === ':' && i >= 2 && (cleanedLine[i - 2] === '"' || cleanedLine[i - 2] === "'"));
      if (isTokenStart) {
        return ch === '&' ? 'yaml_anchor_forbidden' : ch === '*' ? 'yaml_alias_forbidden' : 'yaml_tag_forbidden';
      }
    }
  }
  return null;
}

/**
 * Quote-only-at-token-start comma splitter for YAML flow sequences/maps.
 * Rejects quotes opened mid-token, misplaced quotes inside plain tokens, or trailing chars after closing quotes.
 */
function splitYamlFlowItems(inner) {
  const items = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  let justClosedQuote = false;
  let tokenHasNonSpace = false;
  let depth = 0;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];

    if (inSingle) {
      cur += ch;
      if (ch === "'") {
        if (inner[i + 1] === "'") {
          cur += inner[i + 1];
          i += 1;
        } else {
          inSingle = false;
          justClosedQuote = true;
        }
      }
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '\\') {
        if (i + 1 >= inner.length) return { items: [], error: 'unbalanced_yaml_flow_tokens' };
        cur += inner[i + 1];
        i += 1; // 2-char escape pair
        continue;
      }
      if (ch === '"') {
        inDouble = false;
        justClosedQuote = true;
      }
      continue;
    }

    if (justClosedQuote) {
      if (/\s/.test(ch)) {
        cur += ch;
        continue;
      }
      if (ch === ',' || ch === ':') {
        justClosedQuote = false;
        if (ch === ',' && depth === 0) {
          items.push(cur.trim());
          cur = '';
          tokenHasNonSpace = false;
        } else {
          cur += ch;
          tokenHasNonSpace = false;
        }
        continue;
      }
      return { items: [], error: 'trailing_chars_after_quoted_flow_token' };
    }

    if (ch === "'" || ch === '"') {
      if (tokenHasNonSpace) {
        return { items: [], error: 'misplaced_quote_in_flow_token' };
      }
      if (ch === "'") inSingle = true;
      else inDouble = true;
      tokenHasNonSpace = true;
      cur += ch;
      continue;
    }

    if (ch === '[' || ch === '{') {
      depth += 1;
      tokenHasNonSpace = true;
      cur += ch;
      continue;
    }
    if (ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
      tokenHasNonSpace = true;
      cur += ch;
      continue;
    }

    if (ch === ',' && depth === 0) {
      items.push(cur.trim());
      cur = '';
      tokenHasNonSpace = false;
      continue;
    }

    if (ch === ':' && depth === 0 && (i + 1 === inner.length || /\s/.test(inner[i + 1]))) {
      cur += ch;
      tokenHasNonSpace = false;
      continue;
    }

    if (!/\s/.test(ch)) {
      tokenHasNonSpace = true;
    }
    cur += ch;
  }

  if (inSingle || inDouble || depth !== 0) {
    return { items: [], error: 'unbalanced_yaml_flow_tokens' };
  }
  if (cur.trim()) {
    items.push(cur.trim());
  }
  return { items, error: null };
}

function findYamlKeyColon(str) {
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
        i += 1; // 2-char escape pair
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'" && isQuoteOpenPos(str, i)) {
      inSingle = true;
    } else if (ch === '"' && isQuoteOpenPos(str, i)) {
      inDouble = true;
    } else if (ch === ':') {
      const prev = i > 0 ? str[i - 1] : '';
      const next = i + 1 < str.length ? str[i + 1] : '';
      if (next === '' || /[ \t]/.test(next) || prev === '"' || prev === "'") {
        return i;
      }
    }
  }
  return -1;
}

/**
 * Strict allowlist parser for pnpm `resolution: { ... }` inline flow maps.
 * Rejects ANY unparseable pair, quoted/escaped key, misplaced quote, unknown key, nested flow token, or empty value.
 */
function parseStrictResolutionFlowMap(inner) {
  const map = {};
  const errors = [];
  const trimmed = String(inner || '').trim();
  if (!trimmed) {
    errors.push('empty_resolution_flow_map');
    return { map, errors };
  }
  const split = splitYamlFlowItems(trimmed);
  if (split.error) {
    errors.push(split.error);
    return { map, errors };
  }
  for (const pair of split.items) {
    if (!pair) {
      errors.push('empty_resolution_flow_entry');
      continue;
    }
    const colonIdx = findYamlKeyColon(pair);
    if (colonIdx <= 0) {
      errors.push(`unparseable_resolution_pair:${pair.slice(0, 40)}`);
      continue;
    }
    const rawKey = pair.slice(0, colonIdx).trim();
    const rawVal = pair.slice(colonIdx + 1).trim();
    if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(rawKey)) {
      errors.push(`non_plain_resolution_key:${rawKey.slice(0, 40)}`);
      continue;
    }
    if (!ALLOWED_RESOLUTION_KEYS.has(rawKey)) {
      errors.push(`unknown_resolution_key:${rawKey}`);
      continue;
    }
    if (
      !rawVal ||
      hasDoubleQuoteEscape(rawVal) ||
      hasMisplacedQuotes(rawVal) ||
      rawVal.startsWith('{') ||
      rawVal.startsWith('[')
    ) {
      errors.push(`invalid_resolution_value:${rawKey}`);
      continue;
    }
    const val = unquoteYamlScalar(rawVal);
    if (!val) {
      errors.push(`empty_resolution_value:${rawKey}`);
      continue;
    }
    map[rawKey] = val;
  }
  return { map, errors };
}

function emptyResolution() {
  return { integrity: '', tarball: '', commit: '', repo: '', type: '', directory: '', path: '' };
}

function hasAnyResolutionData(res) {
  return Boolean(res.integrity || res.tarball || res.commit || res.repo || res.type || res.directory || res.path);
}

function isSupportedPnpmLockfileVersion(verStr) {
  const s = unquoteYamlScalar(verStr);
  return /^[6-9](?:\.\d+)?$/.test(s);
}

function normalizePnpmBaseKey(rawKey) {
  let s = String(rawKey || '').trim().replace(/^\/+/, '');
  const parenIdx = s.indexOf('(');
  if (parenIdx >= 0) s = s.slice(0, parenIdx);
  return s.trim();
}

function splitPnpmKeyIdentity(rawKey) {
  const base = normalizePnpmBaseKey(rawKey);
  const searchFrom = base.startsWith('@') ? 1 : 0;
  const atIdx = base.indexOf('@', searchFrom);
  if (atIdx <= 0) return { name: base, version: '' };
  const name = base.slice(0, atIdx).trim();
  const rawVer = base.slice(atIdx + 1).trim();
  const version = isNonRegistryRefString(rawVer) ? rawVer : rawVer.split('_')[0].trim();
  return { name, version };
}

/**
 * Strict allowlist parser for `pnpm-lock.yaml` (`packages:` + `snapshots:` + entry identity validation).
 * Rejects bare `\r`, unrecognized headers, unexpected indents/properties, malformed `resolution:`,
 * mismatched `name`/`version`/`id` metadata, orphan snapshot entries, forbidden snapshot properties,
 * and importers-with-deps-but-zero-packages.
 */
export function parsePnpmPackagesSections(rawYaml) {
  const sections = [];
  const parseErrors = [];
  const text = String(rawYaml || '');

  // B1: Reject bare carriage returns (`\r` not followed by `\n`) immediately
  if (BARE_CR_RE.test(text)) {
    parseErrors.push('bare_carriage_return_forbidden');
    return { sections, parseErrors, lockfileVersion: null };
  }

  let lockfileVersion = null;
  let sawDocKey = false;
  let expectBlockDocRoot = false;
  let seenTopKeys = new Set();
  let curTopSection = null;
  let inPackages = false;
  let inSnapshots = false;
  let curEntries = [];
  let curEntry = null;
  let curPkgProp = null;
  let curSnapEntry = null;
  let curSnapProp = null;
  let curSnapSeenProps = null;
  const snapshotBaseKeys = new Set();
  let importersHasDeps = false;
  let inImporterDepMap = false;
  let importerDepIndent = 0;

  const flushEntry = () => {
    if (curEntry !== null) {
      if (!curEntry.hasResolution || !hasAnyResolutionData(curEntry.resolution)) {
        parseErrors.push(`missing_pnpm_package_resolution:${curEntry.key.slice(0, 60)}`);
      }
      // B4: Validate `name`, `version`, `id` metadata against package key identity
      const { name: keyName, version: keyVer } = splitPnpmKeyIdentity(curEntry.key);
      if (keyName && keyVer && isRegistryVersion(keyVer)) {
        if (curEntry.meta.name && curEntry.meta.name !== keyName) {
          parseErrors.push(`pnpm_entry_identity_mismatch:name(${curEntry.meta.name}!=${keyName})`);
        }
        if (curEntry.meta.version && curEntry.meta.version !== keyVer) {
          parseErrors.push(`pnpm_entry_identity_mismatch:version(${curEntry.meta.version}!=${keyVer})`);
        }
        if (curEntry.meta.id) {
          const normId = normalizePnpmBaseKey(curEntry.meta.id);
          const expectedId = `${keyName}@${keyVer}`;
          if (normId !== expectedId) {
            parseErrors.push(`pnpm_entry_identity_mismatch:id(${curEntry.meta.id}!=${expectedId})`);
          }
        }
      }
      curEntries.push(curEntry);
      curEntry = null;
      curPkgProp = null;
    }
  };

  const closeActiveSections = () => {
    if (inPackages) {
      flushEntry();
      sections.push(curEntries);
      inPackages = false;
      curEntries = [];
    }
    inSnapshots = false;
    curSnapEntry = null;
    curSnapProp = null;
    curSnapSeenProps = null;
  };

  const lines = text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
  for (const rawLine of lines) {
    // Only ASCII spaces/tabs qualify as blank or comment prefix (rejects `<NBSP>#`)
    if (/^[ \t]*$/.test(rawLine) || /^[ \t]*#/.test(rawLine)) {
      continue;
    }

    // F1: Validate per-line quotes, non-ASCII whitespace, and flow brackets BEFORE comment stripping
    const syntaxErr = validateYamlLineSyntax(rawLine, { checkBrackets: inPackages || inSnapshots });
    if (syntaxErr) {
      parseErrors.push(`${syntaxErr}:${rawLine.trim().slice(0, 40)}`);
      continue;
    }

    const cleaned = stripYamlComment(rawLine);
    const trimmed = cleaned.trim();
    if (!trimmed) continue;

    if (rawLine === '---') {
      closeActiveSections();
      curTopSection = null;
      inImporterDepMap = false;
      expectBlockDocRoot = true;
      seenTopKeys = new Set();
      continue;
    }
    if (trimmed === '...' || /^---/.test(trimmed)) {
      parseErrors.push(`unsupported_yaml_doc_marker:${trimmed.slice(0, 40)}`);
      closeActiveSections();
      continue;
    }

    const forbidden = findForbiddenYamlConstruct(cleaned);
    if (forbidden) {
      parseErrors.push(`${forbidden}:${trimmed.slice(0, 40)}`);
      continue;
    }

    const indent = cleaned.length - cleaned.trimStart().length;

    if (indent > 0 && (!sawDocKey || expectBlockDocRoot)) {
      parseErrors.push(`unexpected_indented_root_line:${trimmed.slice(0, 40)}`);
      continue;
    }

    if (indent === 0) {
      closeActiveSections();
      inImporterDepMap = false;
      expectBlockDocRoot = false;
      sawDocKey = true;

      const col0Match = PLAIN_COL0_KEY_RE.exec(rawLine);
      if (!col0Match) {
        parseErrors.push(`unsupported_col0_line:${rawLine.trim().slice(0, 60)}`);
        curTopSection = null;
        continue;
      }

      const topKey = col0Match[1];
      const topRestRaw = col0Match[2];
      if (seenTopKeys.has(topKey)) {
        parseErrors.push(`duplicate_top_level_key:${topKey}`);
      } else {
        seenTopKeys.add(topKey);
      }
      curTopSection = topKey;

      if (topKey === 'lockfileVersion') {
        const cleanRest = stripYamlComment(topRestRaw).trim();
        if (!cleanRest || hasDoubleQuoteEscape(cleanRest) || hasMisplacedQuotes(cleanRest)) {
          parseErrors.push(`invalid_lockfileVersion:${topRestRaw.trim().slice(0, 40)}`);
        } else {
          lockfileVersion = unquoteYamlScalar(cleanRest);
        }
        continue;
      }

      if (topKey === 'packages') {
        if (rawLine !== 'packages:') {
          parseErrors.push(`unsupported_packages_header:${rawLine.slice(0, 60)}`);
          curTopSection = null;
          continue;
        }
        inPackages = true;
        curEntries = [];
        curEntry = null;
        curPkgProp = null;
        continue;
      }

      if (topKey === 'snapshots') {
        if (rawLine === 'snapshots: {}') {
          continue;
        }
        if (rawLine !== 'snapshots:') {
          parseErrors.push(`unsupported_snapshots_header:${rawLine.slice(0, 60)}`);
          curTopSection = null;
          continue;
        }
        inSnapshots = true;
        curSnapEntry = null;
        curSnapProp = null;
        continue;
      }

      continue;
    }

    if (curTopSection === 'importers') {
      if (inImporterDepMap) {
        if (indent <= importerDepIndent) {
          inImporterDepMap = false;
        } else {
          importersHasDeps = true;
        }
      }
      const depSecMatch = /^(\s+)(?:dependencies|devDependencies|optionalDependencies):\s*(.*)$/.exec(cleaned);
      if (depSecMatch) {
        const rest = depSecMatch[2].trim();
        if (!rest) {
          inImporterDepMap = true;
          importerDepIndent = depSecMatch[1].length;
        } else if (rest !== '{}') {
          importersHasDeps = true;
        }
      }
      continue;
    }

    // B3: Strict validation of `snapshots:` section
    if (inSnapshots) {
      if (indent === 2) {
        const colonIdx = findYamlKeyColon(trimmed);
        if (colonIdx <= 0) {
          parseErrors.push(`unparseable_snapshot_line:${trimmed.slice(0, 60)}`);
          curSnapEntry = null;
          curSnapProp = null;
          continue;
        }
        const rawKeyToken = trimmed.slice(0, colonIdx).trim();
        const afterColon = trimmed.slice(colonIdx + 1).trim();
        if (afterColon && afterColon !== '{}') {
          parseErrors.push(`unsupported_inline_snapshot_entry:${rawKeyToken.slice(0, 60)}`);
          curSnapEntry = null;
          curSnapProp = null;
          continue;
        }
        if (hasDoubleQuoteEscape(rawKeyToken) || hasMisplacedQuotes(rawKeyToken)) {
          parseErrors.push(`invalid_snapshot_key:${rawKeyToken.slice(0, 60)}`);
          curSnapEntry = null;
          curSnapProp = null;
          continue;
        }
        const snapKey = unquoteYamlScalar(rawKeyToken);
        const baseKey = normalizePnpmBaseKey(snapKey);
        if (!baseKey) {
          parseErrors.push('empty_snapshot_key');
          curSnapEntry = null;
          curSnapProp = null;
          continue;
        }
        snapshotBaseKeys.add(baseKey);
        curSnapEntry = afterColon === '{}' ? null : baseKey;
        curSnapProp = null;
        curSnapSeenProps = afterColon === '{}' ? null : new Set();
        continue;
      }

      if (curSnapEntry === null) {
        parseErrors.push(`unexpected_indent_in_snapshots:${trimmed.slice(0, 60)}`);
        continue;
      }

      if (indent === 4) {
        const propMatch = /^([A-Za-z][A-Za-z0-9_-]*):(.*)$/.exec(trimmed);
        if (!propMatch) {
          parseErrors.push(`unrecognized_snapshot_property:${trimmed.slice(0, 60)}`);
          curSnapProp = null;
          continue;
        }
        const propName = propMatch[1];
        const propRest = propMatch[2].trim();
        if (curSnapSeenProps && curSnapSeenProps.has(propName)) {
          parseErrors.push(`duplicate_entry_property:${propName}:${curSnapEntry.slice(0, 40)}`);
          curSnapProp = null;
          continue;
        }
        if (curSnapSeenProps) curSnapSeenProps.add(propName);
        if (FORBIDDEN_PNPM_SNAPSHOT_PROPS.has(propName)) {
          parseErrors.push(`snapshot_forbidden_property:${propName}:${curSnapEntry.slice(0, 40)}`);
          curSnapProp = null;
          continue;
        }
        if (!ALLOWED_PNPM_SNAPSHOT_PROPS.has(propName)) {
          parseErrors.push(`unknown_snapshot_property:${propName}:${curSnapEntry.slice(0, 40)}`);
          curSnapProp = null;
          continue;
        }
        if (propName === 'optional') {
          if (propRest !== 'true' && propRest !== 'false') {
            parseErrors.push(`invalid_snapshot_optional_value:${propRest.slice(0, 40)}`);
          }
          curSnapProp = null;
        } else if (propRest && propRest !== '{}' && propRest !== '[]') {
          parseErrors.push(`unsupported_inline_snapshot_property:${propName}`);
          curSnapProp = null;
        } else {
          curSnapProp = propRest ? null : propName;
        }
        continue;
      }

      if (indent === 6) {
        if (curSnapProp === 'dependencies' || curSnapProp === 'optionalDependencies') {
          if (findYamlKeyColon(trimmed) <= 0) {
            parseErrors.push(`unparseable_snapshot_dep:${trimmed.slice(0, 40)}`);
          }
        } else if (curSnapProp === 'transitivePeerDependencies') {
          if (!/^-\s+\S/.test(trimmed)) {
            parseErrors.push(`unparseable_snapshot_peer:${trimmed.slice(0, 40)}`);
          }
        } else {
          parseErrors.push(`unexpected_indent6_in_snapshots:${trimmed.slice(0, 40)}`);
        }
        continue;
      }

      parseErrors.push(`unexpected_indent_${indent}_in_snapshots:${trimmed.slice(0, 40)}`);
      continue;
    }

    if (!inPackages) continue;

    // Inside `packages:` — strict allowlist on indent (2, 4, 6, or 8) and syntax
    if (indent === 2) {
      const colonIdx = findYamlKeyColon(trimmed);
      if (colonIdx <= 0) {
        parseErrors.push(`unparseable_pnpm_package_line:${trimmed.slice(0, 60)}`);
        continue;
      }
      const rawKeyToken = trimmed.slice(0, colonIdx).trim();
      const afterColon = trimmed.slice(colonIdx + 1).trim();
      if (afterColon) {
        parseErrors.push(`unsupported_inline_pnpm_package_entry:${rawKeyToken.slice(0, 60)}`);
        continue;
      }
      if (hasDoubleQuoteEscape(rawKeyToken) || hasMisplacedQuotes(rawKeyToken)) {
        parseErrors.push(`escaped_pnpm_package_key:${rawKeyToken.slice(0, 60)}`);
        continue;
      }
      flushEntry();
      const key = unquoteYamlScalar(rawKeyToken);
      if (!key) {
        parseErrors.push('empty_pnpm_package_key');
        continue;
      }
      if (key.startsWith('/')) {
        const afterSlash = key.slice(1);
        const searchFrom = afterSlash.startsWith('@') ? 1 : 0;
        if (afterSlash.indexOf('@', searchFrom) <= 0) {
          parseErrors.push(`unsupported_pnpm_v5_package_key:${key.slice(0, 60)}`);
        }
      }
      curEntry = {
        key,
        hasPlatform: false,
        hasResolution: false,
        resolution: emptyResolution(),
        meta: { name: '', version: '', id: '' },
        seenProps: new Set(),
      };
      curPkgProp = null;
      continue;
    }

    if (curEntry === null) {
      parseErrors.push(`unexpected_indent_before_pnpm_package_entry:${trimmed.slice(0, 60)}`);
      continue;
    }

    if (indent === 4) {
      const propMatch = /^([A-Za-z][A-Za-z0-9_-]*):(.*)$/.exec(trimmed);
      if (!propMatch) {
        parseErrors.push(`unrecognized_pnpm_package_property:${trimmed.slice(0, 60)}`);
        curPkgProp = null;
        continue;
      }
      const propName = propMatch[1];
      const propRest = propMatch[2].trim();
      if (curEntry.seenProps.has(propName)) {
        parseErrors.push(`duplicate_entry_property:${propName}:${curEntry.key.slice(0, 40)}`);
        curPkgProp = null;
        continue;
      }
      curEntry.seenProps.add(propName);
      if (!ALLOWED_PNPM_PACKAGE_PROPS.has(propName)) {
        parseErrors.push(`unknown_pnpm_package_property:${propName}`);
        curPkgProp = null;
        continue;
      }
      curPkgProp = propName;

      if (propName === 'os' || propName === 'cpu') {
        curEntry.hasPlatform = true;
      }

      // B4: Capture `name`, `version`, `id` metadata for strict identity verification
      if (propName === 'name' || propName === 'version' || propName === 'id') {
        if (!propRest || hasDoubleQuoteEscape(propRest) || hasMisplacedQuotes(propRest)) {
          parseErrors.push(`invalid_pnpm_entry_${propName}:${curEntry.key.slice(0, 40)}`);
        } else {
          curEntry.meta[propName] = unquoteYamlScalar(propRest);
        }
        curPkgProp = null;
        continue;
      }

      if (propName === 'resolution') {
        curEntry.hasResolution = true;
        if (propRest.startsWith('{') && propRest.endsWith('}')) {
          const { map, errors } = parseStrictResolutionFlowMap(propRest.slice(1, -1));
          for (const e of errors) parseErrors.push(`${e}:${curEntry.key.slice(0, 40)}`);
          for (const [rk, rv] of Object.entries(map)) {
            curEntry.resolution[rk] = rv;
          }
          curPkgProp = null;
        } else if (!propRest) {
          // Multi-line block `resolution:` — sub-properties parsed at indent 6
        } else {
          parseErrors.push(`unsupported_pnpm_resolution_shape:${curEntry.key.slice(0, 60)}`);
          curPkgProp = null;
        }
      }
      continue;
    }

    if (indent === 6) {
      if (curPkgProp === 'resolution') {
        const subMatch = /^([A-Za-z][A-Za-z0-9_-]*):\s*(\S.*)$/.exec(trimmed);
        if (!subMatch) {
          parseErrors.push(`unparseable_pnpm_resolution_subprop:${trimmed.slice(0, 60)}`);
          continue;
        }
        const rk = subMatch[1];
        const rvRaw = subMatch[2].trim();
        if (!ALLOWED_RESOLUTION_KEYS.has(rk)) {
          parseErrors.push(`unknown_resolution_key:${rk}`);
          continue;
        }
        if (hasDoubleQuoteEscape(rvRaw) || hasMisplacedQuotes(rvRaw) || rvRaw.startsWith('{') || rvRaw.startsWith('[')) {
          parseErrors.push(`invalid_resolution_value:${rk}`);
          continue;
        }
        const rv = unquoteYamlScalar(rvRaw);
        if (!rv) {
          parseErrors.push(`empty_resolution_value:${rk}`);
          continue;
        }
        curEntry.resolution[rk] = rv;
        continue;
      }

      if (curPkgProp && PNPM_SUB_LIST_PROPS.has(curPkgProp)) {
        if (!/^-\s+\S/.test(trimmed)) {
          parseErrors.push(`unparseable_pnpm_list_item:${curPkgProp}:${trimmed.slice(0, 40)}`);
        }
        continue;
      }

      if (curPkgProp && PNPM_SUB_MAP_PROPS.has(curPkgProp)) {
        const colonIdx = findYamlKeyColon(trimmed);
        if (colonIdx <= 0) {
          parseErrors.push(`unparseable_pnpm_map_entry:${curPkgProp}:${trimmed.slice(0, 40)}`);
        }
        continue;
      }

      parseErrors.push(`unexpected_indent6_under_${curPkgProp || 'none'}:${trimmed.slice(0, 40)}`);
      continue;
    }

    if (indent === 8 && curPkgProp === 'peerDependenciesMeta') {
      if (!/^optional:\s+(?:true|false)$/.test(trimmed)) {
        parseErrors.push(`unrecognized_peerDependenciesMeta_field:${trimmed.slice(0, 40)}`);
      }
      continue;
    }

    parseErrors.push(`unexpected_indent_${indent}_in_pnpm_packages:${trimmed.slice(0, 40)}`);
  }

  closeActiveSections();

  if (lockfileVersion === null || !isSupportedPnpmLockfileVersion(lockfileVersion)) {
    parseErrors.push(`unsupported_pnpm_lockfile_version:${lockfileVersion ?? 'missing'}`);
  }

  // B3: Cross-check every snapshot key against the parsed `packages:` map
  const parsedPkgBaseKeys = new Set();
  for (const sec of sections) {
    for (const entry of sec) {
      parsedPkgBaseKeys.add(normalizePnpmBaseKey(entry.key));
    }
  }
  for (const snapBaseKey of snapshotBaseKeys) {
    if (!parsedPkgBaseKeys.has(snapBaseKey)) {
      parseErrors.push(`snapshot_missing_package:${snapBaseKey.slice(0, 60)}`);
    }
  }

  const totalParsedEntries = sections.reduce((sum, sec) => sum + sec.length, 0);
  if (importersHasDeps && totalParsedEntries === 0) {
    parseErrors.push('importers_declare_deps_but_zero_packages_parsed');
  }

  return { sections, parseErrors, lockfileVersion };
}

export function countPnpmLockPackages(rawYaml, { collapseNativeStubs = true } = {}) {
  const { sections } = parsePnpmPackagesSections(rawYaml);
  if (sections.length === 0) return 0;
  let bestEntries = sections[0];
  for (let i = 1; i < sections.length; i += 1) {
    if (sections[i].length > bestEntries.length) bestEntries = sections[i];
  }
  if (bestEntries.length === 0) return 0;
  if (!collapseNativeStubs) return bestEntries.length;

  const optDepNames = new Set();
  let inOpt = false;
  let optIndent = 0;
  const lines = String(rawYaml || '').split(/\r?\n/);
  for (const ln of lines) {
    const mO = /^(\s*)optionalDependencies:\s*$/.exec(ln);
    if (mO) {
      inOpt = true;
      optIndent = mO[1].length;
      continue;
    }
    if (inOpt) {
      if (!ln.trim()) continue;
      const lead = ln.length - ln.trimStart().length;
      if (lead <= optIndent) {
        inOpt = false;
        continue;
      }
      const mK = /^\s+['"]?(@?[A-Za-z0-9._/-]+)['"]?:/.exec(ln);
      if (mK) optDepNames.add(mK[1]);
    }
  }

  let count = 0;
  const seenFams = new Set();
  for (const { key: rawK, hasPlatform } of bestEntries) {
    const stripped = rawK.replace(/^@+/, '');
    let pkgName = rawK;
    let verPart = '';
    if (stripped.includes('@')) {
      const lastAt = rawK.lastIndexOf('@');
      pkgName = rawK.slice(0, lastAt);
      verPart = rawK.slice(lastAt + 1);
    }
    const verKey = versionFamilyKey(verPart);
    const isOptEntry = hasPlatform && optDepNames.has(pkgName);
    const fam = nativePlatformFamily(pkgName, isOptEntry);
    if (fam) {
      const famKey = `${fam}@${verKey}`;
      if (!seenFams.has(famKey)) {
        seenFams.add(famKey);
        count += 1;
      }
    } else {
      count += 1;
    }
  }
  return count;
}

function countCargoTomlDirect(rawToml) {
  const direct = new Set();
  let section = '';
  for (const line of String(rawToml || '').split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith('#')) continue;
    if (s.startsWith('[')) {
      section = s.replace(/^[\[\s]+|[\]\s]+$/g, '').toLowerCase();
      continue;
    }
    if (
      section === 'dependencies' ||
      section === 'dev-dependencies' ||
      section === 'build-dependencies' ||
      section === 'workspace.dependencies'
    ) {
      const m = /^([A-Za-z0-9_-]+)\s*=/.exec(s);
      if (m) direct.add(`cargo:${m[1]}`);
    }
  }
  return direct;
}

function countPyprojectDirect(rawToml) {
  const direct = new Set();
  let inDeps = false;
  for (const line of String(rawToml || '').split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith('#')) continue;
    if (/^dependencies\s*=\s*\[/.test(s)) {
      inDeps = true;
      const afterBracket = s.slice(s.indexOf('[') + 1);
      if (afterBracket.includes(']')) {
        for (const m of afterBracket.matchAll(/["']([A-Za-z0-9._-]+)/g)) {
          direct.add(`pypi:${m[1].toLowerCase()}`);
        }
        inDeps = false;
      }
      continue;
    }
    if (inDeps) {
      if (s.includes(']')) inDeps = false;
      for (const m of s.matchAll(/["']([A-Za-z0-9._-]+)/g)) {
        direct.add(`pypi:${m[1].toLowerCase()}`);
      }
    }
  }
  return direct;
}

function countGomodDirect(rawGomod) {
  const direct = new Set();
  let inBlock = false;
  for (const line of String(rawGomod || '').split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith('//')) continue;
    if (s.startsWith('require (')) {
      inBlock = true;
      continue;
    }
    if (inBlock && s === ')') {
      inBlock = false;
      continue;
    }
    if (inBlock || s.startsWith('require ')) {
      const body = s.startsWith('require ') ? s.slice('require '.length).trim() : s;
      if (body.includes('// indirect')) continue;
      const m = GO_REQUIRE_LINE_RE.exec(body);
      if (m) direct.add(`go:${m[1]}`);
    }
  }
  return direct;
}

function countGosumEntries(rawGosum) {
  const mods = new Set();
  for (const line of String(rawGosum || '').split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 2 && !parts[1].endsWith('/go.mod')) {
      mods.add(`${parts[0]}\0${parts[1]}`);
    }
  }
  return mods.size;
}

function sha512Sri(buffer) {
  return `sha512-${createHash('sha512').update(buffer).digest('base64')}`;
}

function isZeroFilled(buf) {
  for (const b of buf) if (b !== 0) return false;
  return true;
}

/** Read a NUL-terminated tar string field. Returns null for hidden bytes after the NUL or non-printable/non-ASCII bytes. */
function readTarString(field) {
  const nul = field.indexOf(0);
  const body = nul < 0 ? field : field.subarray(0, nul);
  if (nul >= 0 && !isZeroFilled(field.subarray(nul))) return null;
  for (const b of body) if (b < 0x20 || b > 0x7e) return null;
  return body.toString('latin1');
}

/** Read a strict octal tar number field. Returns null for GNU base-256 or any other encoding. */
function readTarOctal(field) {
  const m = /^ *([0-7]+)[ \0]*$/.exec(field.toString('latin1'));
  return m ? Number.parseInt(m[1], 8) : null;
}

/**
 * Verify the CONTENT of a vendored first-party tarball, not just its hash: a matching SRI only proves the
 * lockfile and the bytes agree, and one PR can change both. Accepts plain POSIX ustar only; anything another
 * extractor could read differently (PAX/GNU records, links, duplicates, trailing data) is rejected.
 */
export function verifyFirstPartyTarballContents(tgzBuffer, expectedSemver, expectedPkg) {
  const fail = (detail) => ({ ok: false, reason: `first_party_tarball_content_rejected:${detail}` });

  let tar;
  try {
    tar = gunzipSync(tgzBuffer, { maxOutputLength: FIRST_PARTY_TARBALL_MAX_UNPACKED_BYTES });
  } catch (err) {
    return fail(err?.code === 'ERR_BUFFER_TOO_LARGE' ? 'unpacked_size_limit_exceeded' : 'gunzip_failed');
  }
  if (tar.length === 0 || tar.length % TAR_BLOCK !== 0) return fail('tar_truncated');

  const seen = new Set();
  let manifestBytes = null;
  let sawEnd = false;
  let off = 0;
  while (off < tar.length) {
    const header = tar.subarray(off, off + TAR_BLOCK);
    if (isZeroFilled(header)) {
      // End-of-archive: at least two zero blocks and nothing but zeros afterwards (no hidden trailing entries)
      if (tar.length - off < TAR_BLOCK * 2 || !isZeroFilled(tar.subarray(off))) return fail('tar_data_after_end');
      sawEnd = true;
      break;
    }

    let sum = 0;
    for (let i = 0; i < TAR_BLOCK; i += 1) sum += i >= 148 && i < 156 ? 0x20 : header[i];
    if (readTarOctal(header.subarray(148, 156)) !== sum) return fail('tar_bad_header_checksum');
    if (header.toString('latin1', 257, 265) !== 'ustar\x0000') return fail('tar_not_posix_ustar');

    const typeByte = header[156];
    const isFile = typeByte === 0x30 || typeByte === 0;
    const isDir = typeByte === 0x35;
    if (!isFile && !isDir) return fail(`tar_forbidden_entry_type:0x${typeByte.toString(16)}`);

    const name = readTarString(header.subarray(0, 100));
    const prefix = readTarString(header.subarray(345, 500));
    if (!name || prefix === null) return fail('tar_invalid_entry_name');
    if (!isZeroFilled(header.subarray(157, 257))) return fail('tar_unexpected_linkname');

    const fullName = prefix ? `${prefix}/${name}` : name;
    const label = JSON.stringify(fullName.slice(0, 120));
    if (isFile && fullName.endsWith('/')) return fail(`tar_forbidden_path:${label}`);
    const entryPath = isDir && fullName.endsWith('/') ? fullName.slice(0, -1) : fullName;
    const segments = entryPath.split('/');
    if (
      !FIRST_PARTY_TARBALL_PATH_RE.test(entryPath) ||
      /[\\:]/.test(entryPath) ||
      segments.some((s) => s === '' || s === '.' || s === '..' || s.toLowerCase() === 'node_modules')
    ) {
      return fail(`tar_forbidden_path:${label}`);
    }
    // Case-folded so an entry cannot overwrite another one on Windows/macOS checkouts either
    const foldedPath = entryPath.toLowerCase();
    if (seen.has(foldedPath)) return fail(`tar_duplicate_entry:${label}`);
    seen.add(foldedPath);

    const size = readTarOctal(header.subarray(124, 136));
    if (size === null || (isDir && size !== 0)) return fail(`tar_invalid_entry_size:${label}`);
    const dataStart = off + TAR_BLOCK;
    const next = dataStart + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;
    if (next > tar.length) return fail('tar_truncated');

    if (entryPath === 'package/package.json') {
      if (!isFile) return fail('package_json_not_regular_file');
      manifestBytes = tar.subarray(dataStart, dataStart + size);
    }
    off = next;
  }
  if (!sawEnd) return fail('tar_missing_end_of_archive');
  if (manifestBytes === null) return fail('package_json_missing');

  let manifest;
  try {
    manifest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifestBytes));
  } catch {
    return fail('package_json_invalid');
  }
  if (!isPlainObject(manifest)) return fail('package_json_not_object');
  if (!expectedPkg || manifest.name !== expectedPkg) return fail('package_json_name_mismatch');
  if (!expectedSemver || manifest.version !== expectedSemver) {
    return fail(`package_json_version_mismatch:expected=${expectedSemver || 'missing'}`);
  }
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    if (!Object.hasOwn(manifest, field)) continue;
    if (!isPlainObject(manifest[field]) || Object.keys(manifest[field]).length > 0) {
      return fail(`package_json_forbidden_${field}`);
    }
  }
  for (const field of ['bundleDependencies', 'bundledDependencies']) {
    const v = manifest[field];
    if (v !== undefined && v !== false && !(Array.isArray(v) && v.length === 0)) {
      return fail(`package_json_forbidden_${field}`);
    }
  }
  if (Object.hasOwn(manifest, 'scripts')) {
    if (!isPlainObject(manifest.scripts)) return fail('package_json_invalid_scripts');
    const lifecycle = FIRST_PARTY_FORBIDDEN_SCRIPTS.filter((s) => Object.hasOwn(manifest.scripts, s));
    if (lifecycle.length > 0) return fail(`package_json_forbidden_lifecycle_scripts:${lifecycle.join(',')}`);
  }
  return { ok: true, reason: null };
}

function verifyVendoredTarballBytes(relVendorPath, expectedIntegrity, expectedSemver, snapshot, lockfilePath = '', expectedPkg = '') {
  if (!SHA512_SRI_RE.test(String(expectedIntegrity || ''))) {
    return { ok: false, reason: 'first_party_tarball_missing_or_invalid_sha512_integrity' };
  }
  if (!snapshot || typeof snapshot.readFileBuffer !== 'function') {
    return { ok: false, reason: 'first_party_tarball_unverified_no_snapshot' };
  }
  const normLock = lockfilePath ? normalizeRelPath(lockfilePath) : '';
  const lockDir = normLock ? path.posix.dirname(normLock) : '.';
  const tarballRelPath = lockDir && lockDir !== '.' ? path.posix.join(lockDir, relVendorPath) : relVendorPath;

  if (
    (snapshot.symlinks && snapshot.symlinks.has(tarballRelPath)) ||
    (typeof snapshot.hasSymlinkSegment === 'function' && snapshot.hasSymlinkSegment(tarballRelPath))
  ) {
    return { ok: false, reason: `first_party_tarball_symlink_rejected:${tarballRelPath}` };
  }
  if (Array.isArray(snapshot.files) && !snapshot.files.includes(tarballRelPath)) {
    return { ok: false, reason: `first_party_tarball_missing:${tarballRelPath}` };
  }
  const read = snapshot.readFileBuffer(tarballRelPath);
  if (read.error || !read.buffer) {
    return { ok: false, reason: `first_party_tarball_read_failed:${tarballRelPath}` };
  }
  const computed = sha512Sri(read.buffer);
  if (computed !== expectedIntegrity) {
    return {
      ok: false,
      reason: `first_party_tarball_integrity_mismatch:expected=${expectedIntegrity},computed=${computed}`,
    };
  }
  const contents = verifyFirstPartyTarballContents(read.buffer, expectedSemver, expectedPkg);
  if (!contents.ok) return { ok: false, reason: contents.reason };
  return { ok: true, tarballRelPath, reason: null };
}

function extractFirstPartyPinnedCommit(refStr, firstParty) {
  const s = String(refStr || '').trim();
  if (!s || !firstParty) return null;
  const gm = firstParty.pinnedGitRe.exec(s);
  if (gm) return gm[1];
  const cm = firstParty.codeloadRe.exec(s);
  if (cm) return cm[1];
  return null;
}

/**
 * Strict, fail-closed first-party verifier for a single caller-configured package in `package-lock.json`.
 * Returns `{ matched: false }` when `firstParty` is not configured (fail-closed default).
 */
export function verifyFirstPartyNpm({
  derivedName,
  declaredName = '',
  version = '',
  resolved = '',
  integrity = '',
  isBundled = false,
  snapshot = null,
  lockfilePath = '',
  firstParty = null,
}) {
  if (!firstParty || derivedName !== firstParty.pkg) {
    return { matched: false, ok: false, kind: null, reason: null };
  }
  if (declaredName && declaredName !== firstParty.pkg) {
    return { matched: false, ok: false, kind: null, reason: null };
  }
  const res = String(resolved || '').trim();
  const ver = String(version || '').trim();
  if (!res) {
    return { matched: false, ok: false, kind: null, reason: null };
  }

  // Never exempt public npm registry tarballs from normal registry/soak/OSV/provenance checks
  if (res.startsWith('https://registry.npmjs.org/') || res.startsWith('https://registry.yarnpkg.com/')) {
    return { matched: false, ok: false, kind: null, reason: null };
  }

  // Form A: Vendored tarball
  if (res.startsWith('file:') || res.startsWith('vendor/')) {
    if (isBundled) {
      return { matched: true, ok: false, kind: 'vendored_tarball', reason: 'first_party_tarball_bundled_forbidden' };
    }
    const m = firstParty.tarballRe.exec(res);
    if (!m) {
      return { matched: true, ok: false, kind: 'vendored_tarball', reason: `first_party_tarball_invalid_path:${res}` };
    }
    const relVendorPath = m[1];
    const tarballSemver = m[2];
    if (!ver || ver !== tarballSemver) {
      return {
        matched: true,
        ok: false,
        kind: 'vendored_tarball',
        reason: `first_party_tarball_version_mismatch:version=${ver || 'missing'},tarball=${tarballSemver}`,
      };
    }
    const bytesCheck = verifyVendoredTarballBytes(relVendorPath, integrity, tarballSemver, snapshot, lockfilePath, firstParty.pkg);
    if (!bytesCheck.ok) {
      return { matched: true, ok: false, kind: 'vendored_tarball', reason: bytesCheck.reason };
    }
    return { matched: true, ok: true, kind: 'vendored_tarball', tarballRelPath: bytesCheck.tarballRelPath, reason: null };
  }

  // Form B: Exact 40-char commit-pinned GitHub ref on configured first-party repo
  const commitSha = extractFirstPartyPinnedCommit(res, firstParty);
  if (commitSha) {
    if (isBundled) {
      return { matched: true, ok: false, kind: 'pinned_git', reason: 'first_party_git_bundled_forbidden' };
    }
    if (ver && !PLAIN_SEMVER_RE.test(ver)) {
      const verCommit = extractFirstPartyPinnedCommit(ver, firstParty);
      if (verCommit !== commitSha) {
        return { matched: true, ok: false, kind: 'pinned_git', reason: `first_party_git_version_commit_mismatch:${ver}` };
      }
    }
    return { matched: true, ok: true, kind: 'pinned_git', commit: commitSha, reason: null };
  }

  return { matched: false, ok: false, kind: null, reason: null };
}

/**
 * Strict, fail-closed first-party verifier for a single caller-configured package in `pnpm-lock.yaml`.
 * Returns `{ matched: false }` when `firstParty` is not configured (fail-closed default).
 */
export function verifyFirstPartyPnpm({
  rawKey = '',
  name = '',
  version = '',
  metaName = '',
  metaVersion = '',
  resolution = {},
  snapshot = null,
  lockfilePath = '',
  firstParty = null,
}) {
  if (!firstParty || name !== firstParty.pkg) {
    return { matched: false, ok: false, kind: null, reason: null };
  }
  if (metaName && metaName !== firstParty.pkg) {
    return { matched: false, ok: false, kind: null, reason: null };
  }

  const res = resolution || {};
  const ver = String(version || '').trim();
  const tarball = String(res.tarball || '').trim();
  const repo = String(res.repo || '').trim();
  const commit = String(res.commit || '').trim();
  const type = String(res.type || '').trim();
  const dir = String(res.directory || '').trim();
  const resPath = String(res.path || '').trim();
  const integrity = String(res.integrity || '').trim();

  // Form A: Vendored tarball
  const looksLikeVendorTarball =
    tarball.startsWith('file:') ||
    tarball.startsWith('vendor/') ||
    ver.startsWith('file:');
  if (looksLikeVendorTarball) {
    if (type || commit || repo || dir || resPath) {
      return { matched: true, ok: false, kind: 'vendored_tarball', reason: 'first_party_tarball_conflicting_resolution' };
    }
    let relVendorPath = '';
    let tarballSemver = '';
    if (tarball) {
      const tm = firstParty.tarballRe.exec(tarball);
      if (!tm) {
        return { matched: true, ok: false, kind: 'vendored_tarball', reason: `first_party_tarball_invalid_path:${tarball}` };
      }
      relVendorPath = tm[1];
      tarballSemver = tm[2];
    }
    if (ver.startsWith('file:')) {
      const vm = firstParty.fileTarballRe.exec(ver);
      if (!vm) {
        return { matched: true, ok: false, kind: 'vendored_tarball', reason: `first_party_tarball_invalid_key_path:${ver}` };
      }
      if (relVendorPath && relVendorPath !== vm[1]) {
        return {
          matched: true,
          ok: false,
          kind: 'vendored_tarball',
          reason: `first_party_tarball_path_mismatch:key=${vm[1]},tarball=${relVendorPath}`,
        };
      }
      relVendorPath = vm[1];
      tarballSemver = vm[2];
    } else if (!ver || ver !== tarballSemver) {
      return {
        matched: true,
        ok: false,
        kind: 'vendored_tarball',
        reason: `first_party_tarball_version_mismatch:version=${ver || 'missing'},tarball=${tarballSemver}`,
      };
    }
    if (metaVersion && tarballSemver && metaVersion !== tarballSemver) {
      return {
        matched: true,
        ok: false,
        kind: 'vendored_tarball',
        reason: `first_party_tarball_meta_version_mismatch:meta=${metaVersion},tarball=${tarballSemver}`,
      };
    }
    if (!relVendorPath) {
      return { matched: true, ok: false, kind: 'vendored_tarball', reason: `first_party_tarball_missing_path:${rawKey}` };
    }
    const bytesCheck = verifyVendoredTarballBytes(relVendorPath, integrity, tarballSemver, snapshot, lockfilePath, firstParty.pkg);
    if (!bytesCheck.ok) {
      return { matched: true, ok: false, kind: 'vendored_tarball', reason: bytesCheck.reason };
    }
    return { matched: true, ok: true, kind: 'vendored_tarball', tarballRelPath: bytesCheck.tarballRelPath, reason: null };
  }

  // Form B1: pnpm git resolution (`{type: git, repo: https://github.com/<owner>/<repo>.git, commit: <sha40>}`)
  if (type === 'git' || repo || commit) {
    if (tarball || dir || resPath) {
      return { matched: true, ok: false, kind: 'pinned_git', reason: 'first_party_git_conflicting_resolution' };
    }
    if (type && type !== 'git') {
      return { matched: true, ok: false, kind: 'pinned_git', reason: `first_party_git_invalid_type:${type}` };
    }
    if (!firstParty.gitRepoRe.test(repo) || !SHA40_LOWER_RE.test(commit)) {
      return { matched: false, ok: false, kind: null, reason: null };
    }
    if (ver && !PLAIN_SEMVER_RE.test(ver)) {
      const verCommit = extractFirstPartyPinnedCommit(ver, firstParty);
      if (verCommit !== commit) {
        return { matched: true, ok: false, kind: 'pinned_git', reason: `first_party_git_key_commit_mismatch:${ver}` };
      }
    }
    return { matched: true, ok: true, kind: 'pinned_git', commit, reason: null };
  }

  // Form B2: pnpm tarball resolution using codeload or pinned git URL
  if (tarball) {
    const commitSha = extractFirstPartyPinnedCommit(tarball, firstParty);
    if (commitSha) {
      if (type || dir || resPath) {
        return { matched: true, ok: false, kind: 'pinned_git', reason: 'first_party_git_conflicting_resolution' };
      }
      if (ver && !PLAIN_SEMVER_RE.test(ver)) {
        const verCommit = extractFirstPartyPinnedCommit(ver, firstParty);
        if (verCommit !== commitSha) {
          return { matched: true, ok: false, kind: 'pinned_git', reason: `first_party_git_key_commit_mismatch:${ver}` };
        }
      }
      return { matched: true, ok: true, kind: 'pinned_git', commit: commitSha, reason: null };
    }
  }

  return { matched: false, ok: false, kind: null, reason: null };
}

function isNonRegistryPnpmEntry(rawKey, name, version, resolution) {
  if (!version) return `missing_package_version:${rawKey}`;
  if (isNonRegistryRefString(rawKey) || isNonRegistryRefString(version)) {
    return `non_registry_spec:${rawKey}`;
  }
  if (resolution.type === 'git' || resolution.commit || resolution.repo) {
    return `git_resolution:${resolution.repo || resolution.commit || 'git'}`;
  }
  if (resolution.type === 'directory' || resolution.directory || resolution.path) {
    return `directory_resolution:${resolution.directory || resolution.path || 'directory'}`;
  }
  if (resolution.tarball) {
    const check = verifyRegistryTarballUrl(resolution.tarball, name, version);
    if (!check.ok) {
      return `non_registry_tarball:${check.reason}`;
    }
  }
  return null;
}

function upsertSourceEntry(map, id, info) {
  if (!map.has(id)) {
    map.set(id, {
      id,
      name: info.name,
      version: info.version,
      resolvedSet: new Set(),
      integritySet: new Set(),
      hasBundled: false,
      missingIntegrity: false,
      nonRegistryReasons: new Set(),
      firstPartyVerified: false,
      firstPartyErrors: new Set(),
    });
  }
  const rec = map.get(id);
  if (info.resolved) rec.resolvedSet.add(info.resolved);
  if (info.integrity) rec.integritySet.add(info.integrity);
  if (info.inBundle) rec.hasBundled = true;
  if (info.missingIntegrity) rec.missingIntegrity = true;
  if (info.nonRegistryReason) rec.nonRegistryReasons.add(info.nonRegistryReason);
  if (info.firstPartyVerified) rec.firstPartyVerified = true;
  if (info.firstPartyError) rec.firstPartyErrors.add(info.firstPartyError);
}

export function extractNpmLockPackages(rawJson, { snapshot = null, lockfilePath = '', firstParty = null } = {}) {
  let data;
  try {
    data = JSON.parse(rawJson);
  } catch (err) {
    return {
      packages: new Map(),
      sources: new Map(),
      unsupportedVersion: false,
      error: `npm_lock_parse_error:${err.message}`,
    };
  }
  if (!isPlainObject(data)) {
    return { packages: new Map(), sources: new Map(), unsupportedVersion: false, error: 'npm_lock_root_not_dict' };
  }

  // B6: Strictly require lockfileVersion === 2 || lockfileVersion === 3 AND a `packages` object
  const lv = data.lockfileVersion;
  if ((lv !== 2 && lv !== 3) || !isPlainObject(data.packages)) {
    if (lv !== 2 && lv !== 3) {
      return { packages: new Map(), sources: new Map(), unsupportedVersion: true, error: null };
    }
    return { packages: new Map(), sources: new Map(), unsupportedVersion: false, error: 'npm_lock_missing_packages' };
  }

  const packages = new Map();
  const sources = new Map();

  for (const [k, v] of Object.entries(data.packages)) {
    if (!k || !k.includes('node_modules/') || !isPlainObject(v) || v.link) continue;
    const nmIdx = k.lastIndexOf('node_modules/');
    const derivedName = k.slice(nmIdx + 'node_modules/'.length);
    if (!derivedName) continue;

    const declaredName = typeof v.name === 'string' && v.name.trim() ? v.name.trim() : '';
    const version = typeof v.version === 'string' ? v.version.trim() : '';
    const resolved = typeof v.resolved === 'string' ? v.resolved.trim() : '';
    const integrity = typeof v.integrity === 'string' ? v.integrity.trim() : '';
    const isBundled = Boolean(v.inBundle || v.bundled);

    let auditedName = derivedName;
    let nonRegistryReason = null;
    let firstPartyVerified = false;
    let firstPartyError = null;

    // Strict, fail-closed first-party verifier (enabled only when caller configures firstParty)
    const fp = verifyFirstPartyNpm({
      derivedName,
      declaredName,
      version,
      resolved,
      integrity,
      isBundled,
      snapshot,
      lockfilePath,
      firstParty,
    });

    if (fp.matched) {
      if (fp.ok) {
        firstPartyVerified = true;
      } else {
        nonRegistryReason = fp.reason;
        firstPartyError = fp.reason;
      }
    } else if (!version) {
      nonRegistryReason = `missing_package_version:${k}`;
    } else if (isNonRegistryRefString(version)) {
      nonRegistryReason = `non_registry_version:${version}`;
    } else if (declaredName && declaredName !== derivedName) {
      if (!resolved) {
        nonRegistryReason = `unverified_alias_missing_resolved:path=${derivedName},name=${declaredName}`;
      } else {
        const aliasCheck = verifyRegistryTarballUrl(resolved, declaredName, version);
        if (aliasCheck.ok) {
          auditedName = declaredName;
        } else {
          nonRegistryReason = `unverified_alias_resolved_mismatch:path=${derivedName},name=${declaredName},${aliasCheck.reason}`;
        }
      }
    } else if (resolved) {
      const urlCheck = verifyRegistryTarballUrl(resolved, derivedName, version);
      if (!urlCheck.ok) {
        nonRegistryReason = urlCheck.reason;
      }
    }

    // B6: Track missing integrity on non-bundled registry entries (verified first-party already validated)
    const missingIntegrity = !firstPartyVerified && !isBundled && !integrity && !nonRegistryReason;

    const id = version ? `${auditedName}@${version}` : `${auditedName}@${resolved || k}`;
    upsertSourceEntry(sources, id, {
      name: auditedName,
      version,
      resolved,
      integrity,
      inBundle: isBundled,
      missingIntegrity,
      nonRegistryReason,
      firstPartyVerified,
      firstPartyError,
    });

    // Verified first-party package intentionally skips public npmjs soak/OSV/provenance lookup
    if (!firstPartyVerified && isRegistryVersion(version) && !nonRegistryReason) {
      if (!packages.has(id)) {
        packages.set(id, { name: auditedName, version });
      }
    }
  }
  return { packages, sources, unsupportedVersion: false, error: null };
}

export function extractPnpmLockDetails(rawYaml, { snapshot = null, lockfilePath = '', firstParty = null } = {}) {
  const { sections, parseErrors, lockfileVersion } = parsePnpmPackagesSections(rawYaml);
  const packages = new Map();
  const sources = new Map();

  for (const entries of sections) {
    for (const { key: rawKey, resolution, meta } of entries) {
      const { name, version } = splitPnpmKeyIdentity(rawKey);
      if (!name) continue;

      const fp = verifyFirstPartyPnpm({
        rawKey,
        name,
        version,
        metaName: meta?.name || '',
        metaVersion: meta?.version || '',
        resolution,
        snapshot,
        lockfilePath,
        firstParty,
      });

      let nonRegistryReason = null;
      let firstPartyVerified = false;
      let firstPartyError = null;
      if (fp.matched) {
        if (fp.ok) {
          firstPartyVerified = true;
        } else {
          nonRegistryReason = fp.reason;
          firstPartyError = fp.reason;
        }
      } else {
        nonRegistryReason = isNonRegistryPnpmEntry(rawKey, name, version, resolution);
      }

      const resolved =
        resolution.tarball ||
        (resolution.repo ? `${resolution.repo}#${resolution.commit || ''}` : '') ||
        resolution.directory ||
        resolution.path ||
        '';
      const id = version ? `${name}@${version}` : rawKey;

      const missingIntegrity = !firstPartyVerified && !resolution.integrity && !nonRegistryReason;
      upsertSourceEntry(sources, id, {
        name,
        version,
        resolved,
        integrity: resolution.integrity || '',
        inBundle: false,
        missingIntegrity,
        nonRegistryReason,
        firstPartyVerified,
        firstPartyError,
      });

      // Verified first-party package intentionally skips public npmjs soak/OSV/provenance lookup
      if (!firstPartyVerified && version && isRegistryVersion(version) && !nonRegistryReason) {
        if (!packages.has(id)) {
          packages.set(id, { name, version });
        }
      }
    }
  }
  return { packages, sources, parseErrors, lockfileVersion };
}

export function extractPnpmLockPackages(rawYaml, options = {}) {
  return extractPnpmLockDetails(rawYaml, options).packages;
}

export function extractNpmInstallScriptPackages(rawJson) {
  let data;
  try {
    data = JSON.parse(rawJson);
  } catch (err) {
    return { packages: new Map(), error: `npm_lock_parse_error:${err.message}` };
  }
  if (!isPlainObject(data)) {
    return { packages: new Map(), error: 'npm_lock_root_not_dict' };
  }
  const packages = new Map();
  if (isPlainObject(data.packages)) {
    for (const [k, v] of Object.entries(data.packages)) {
      if (!k || !k.includes('node_modules/') || !isPlainObject(v) || v.link) continue;
      const hasInstallScriptFlag = Object.prototype.hasOwnProperty.call(v, 'hasInstallScript') && v.hasInstallScript !== false;
      const hasEmbeddedScripts = isPlainObject(v.scripts) && Object.keys(v.scripts).length > 0;
      if (!hasInstallScriptFlag && !hasEmbeddedScripts) continue;

      const nmIdx = k.lastIndexOf('node_modules/');
      const derivedName = k.slice(nmIdx + 'node_modules/'.length);
      const declaredName = typeof v.name === 'string' && v.name.trim() ? v.name.trim() : '';
      const version = typeof v.version === 'string' ? v.version.trim() : '';
      const resolved = typeof v.resolved === 'string' ? v.resolved.trim() : '';
      let name = derivedName;
      if (declaredName && declaredName !== derivedName && resolved) {
        if (verifyRegistryTarballUrl(resolved, declaredName, version).ok) {
          name = declaredName;
        }
      }
      if (!name) continue;
      if (!packages.has(name)) {
        packages.set(name, { name, version, path: k });
      }
    }
  }
  return { packages, error: null };
}

function findUnquotedChar(str, target) {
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
        i += 1; // 2-char escape pair
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'" && isQuoteOpenPos(str, i)) {
      inSingle = true;
    } else if (ch === '"' && isQuoteOpenPos(str, i)) {
      inDouble = true;
    } else if (ch === target) {
      return i;
    }
  }
  return -1;
}

function isUnsupportedYamlScalarToken(rawToken) {
  const s = String(rawToken || '').trim();
  if (!s) return true;
  if (hasDoubleQuoteEscape(s) || hasMisplacedQuotes(s)) return true;
  if (
    s.startsWith('{') ||
    s.startsWith('[') ||
    s.startsWith('*') ||
    s.startsWith('&') ||
    s.startsWith('!') ||
    s === '|' ||
    s === '>' ||
    s === '|-' ||
    s === '>-' ||
    s === '|+' ||
    s === '>+'
  ) {
    return true;
  }
  return false;
}

function isCleanWorkspaceTopKey(rawKeyToken) {
  const s = String(rawKeyToken || '').trim();
  if (/^[A-Za-z][A-Za-z0-9_-]*$/.test(s)) return true;
  if (/^"[^"\\]+"$/.test(s)) return true;
  if (/^'[^']+'$/.test(s)) return true;
  return false;
}

/**
 * Strict allowlist parser for `pnpm-workspace.yaml` build-script policy.
 * Rejects bare `\r`, document markers (`---`/`...`), leading-space root lines, column-0 flow continuations,
 * root flow documents (`{`/`[`), advanced YAML constructs (`?`, `<<`, `&`, `*`, `!`, `%`),
 * misplaced/escaped quotes, non-clean column-0 keys, and any unrecognized syntax under build-script sections.
 * Also tracks `configDependencies` and `neverBuiltDependencies`.
 */
export function parsePnpmWorkspaceBuildPolicy(rawYaml) {
  const built = new Set();
  const configDeps = new Map();
  const parseErrors = [];
  let dangerouslyAllowAllBuilds = false;
  let onlyBuiltDependenciesFile = '';
  let hasNeverBuiltDependencies = false;

  const text = String(rawYaml || '');
  if (BARE_CR_RE.test(text)) {
    parseErrors.push('bare_carriage_return_forbidden');
    return {
      built,
      configDeps,
      dangerouslyAllowAllBuilds,
      onlyBuiltDependenciesFile,
      hasNeverBuiltDependencies,
      parseErrors,
    };
  }

  const lines = text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
  let sawTopKey = false;
  const seenTopKeys = new Set();
  // mode: 'onlyBuiltDependencies' | 'allowBuilds' | 'configDependencies' | 'onlyFlow' | 'allowFlow' | 'configFlow' | 'dangerouslyAllowAllBuilds' | 'onlyBuiltDependenciesFile'
  let mode = null;
  let blockIndent = 0;
  let flowBuf = '';

  const parseFlowList = (buf) => {
    const closeIdx = findUnquotedChar(buf, ']');
    if (closeIdx < 0) {
      parseErrors.push('unclosed_onlyBuiltDependencies_flow_list');
      return;
    }
    const trailing = buf.slice(closeIdx + 1).trim();
    if (trailing) {
      parseErrors.push(`unexpected_trailing_content_after_onlyBuiltDependencies:${trailing.slice(0, 40)}`);
    }
    const inner = buf.slice(0, closeIdx).trim();
    if (!inner) return;
    const split = splitYamlFlowItems(inner);
    if (split.error) {
      parseErrors.push(split.error);
      return;
    }
    for (const item of split.items) {
      if (isUnsupportedYamlScalarToken(item)) {
        parseErrors.push(`unparseable_onlyBuiltDependencies_item:${item.slice(0, 40)}`);
        continue;
      }
      const name = unquoteYamlScalar(item);
      if (!name) {
        parseErrors.push('empty_built_dependency_name');
        continue;
      }
      built.add(name);
    }
  };

  const parseFlowMap = (buf, target) => {
    const closeIdx = findUnquotedChar(buf, '}');
    if (closeIdx < 0) {
      parseErrors.push(`unclosed_${target}_flow_map`);
      return;
    }
    const trailing = buf.slice(closeIdx + 1).trim();
    if (trailing) {
      parseErrors.push(`unexpected_trailing_content_after_${target}:${trailing.slice(0, 40)}`);
    }
    const inner = buf.slice(0, closeIdx).trim();
    if (!inner) return;
    const split = splitYamlFlowItems(inner);
    if (split.error) {
      parseErrors.push(split.error);
      return;
    }
    for (const pair of split.items) {
      const colonIdx = findYamlKeyColon(pair);
      if (colonIdx <= 0) {
        parseErrors.push(`unparseable_${target}_entry:${pair.slice(0, 40)}`);
        continue;
      }
      const rawKey = pair.slice(0, colonIdx).trim();
      const rawVal = pair.slice(colonIdx + 1).trim();
      if (hasDoubleQuoteEscape(rawKey) || hasDoubleQuoteEscape(rawVal) || hasMisplacedQuotes(rawKey) || hasMisplacedQuotes(rawVal)) {
        parseErrors.push(`invalid_${target}_token:${rawKey.slice(0, 40)}`);
        continue;
      }
      const k = unquoteYamlScalar(rawKey);
      const v = unquoteYamlScalar(rawVal);
      if (target === 'allowBuilds') {
        const low = v.toLowerCase();
        if (!k || (low !== 'true' && low !== 'false')) {
          parseErrors.push(`invalid_allowBuilds_value:${pair.slice(0, 40)}`);
          continue;
        }
        if (low === 'true') built.add(k);
      } else if (target === 'configDependencies') {
        if (!k || !v) {
          parseErrors.push(`invalid_configDependencies_value:${pair.slice(0, 40)}`);
          continue;
        }
        configDeps.set(k, v);
      }
    }
  };

  for (const rawLine of lines) {
    // Only ASCII spaces/tabs qualify as blank or comment prefix (rejects `<NBSP>#`)
    if (/^[ \t]*$/.test(rawLine) || /^[ \t]*#/.test(rawLine)) {
      continue;
    }

    // F1/F2: Reject line-spanning unclosed quotes, misplaced flow quotes, & non-ASCII whitespace BEFORE comment stripping
    const inFlowContinuation = mode === 'onlyFlow' || mode === 'allowFlow' || mode === 'configFlow';
    const syntaxErr = validateYamlLineSyntax(rawLine, { checkBrackets: false, inFlowContinuation });
    if (syntaxErr) {
      parseErrors.push(`${syntaxErr}:${rawLine.trim().slice(0, 40)}`);
      continue;
    }

    const cleaned = stripYamlComment(rawLine);
    const trimmed = cleaned.trim();
    if (!trimmed) continue;

    if (trimmed === '---' || trimmed === '...' || /^---\s/.test(trimmed)) {
      parseErrors.push(`unsupported_yaml_doc_marker:${trimmed.slice(0, 40)}`);
      continue;
    }

    const forbidden = findForbiddenYamlConstruct(cleaned);
    if (forbidden) {
      parseErrors.push(`${forbidden}:${trimmed.slice(0, 40)}`);
      continue;
    }

    // B2: Reject column-0 flow continuations (`!rawLine.startsWith(' ')`)
    if (mode === 'onlyFlow' || mode === 'allowFlow' || mode === 'configFlow') {
      if (!rawLine.startsWith(' ')) {
        parseErrors.push(`col0_flow_continuation_forbidden:${trimmed.slice(0, 40)}`);
        mode = null;
        flowBuf = '';
        continue;
      }
      flowBuf += ` ${trimmed}`;
      if (mode === 'onlyFlow' && findUnquotedChar(flowBuf, ']') >= 0) {
        parseFlowList(flowBuf);
        mode = null;
        flowBuf = '';
      } else if (mode === 'allowFlow' && findUnquotedChar(flowBuf, '}') >= 0) {
        parseFlowMap(flowBuf, 'allowBuilds');
        mode = null;
        flowBuf = '';
      } else if (mode === 'configFlow' && findUnquotedChar(flowBuf, '}') >= 0) {
        parseFlowMap(flowBuf, 'configDependencies');
        mode = null;
        flowBuf = '';
      }
      continue;
    }

    const indent = cleaned.length - cleaned.trimStart().length;

    if (!sawTopKey) {
      if (indent > 0) {
        parseErrors.push(`unexpected_indented_root_line:${trimmed.slice(0, 40)}`);
        continue;
      }
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        parseErrors.push('unsupported_root_flow_document');
        continue;
      }
    }

    if (mode === 'dangerouslyAllowAllBuilds') {
      if (indent > blockIndent) {
        const normalizedVal = unquoteYamlScalar(trimmed).toLowerCase();
        if (hasDoubleQuoteEscape(trimmed) || hasMisplacedQuotes(trimmed)) {
          parseErrors.push(`escaped_yaml_value_unsupported:${trimmed.slice(0, 40)}`);
        } else if (normalizedVal === 'true') {
          dangerouslyAllowAllBuilds = true;
        } else if (normalizedVal !== 'false') {
          parseErrors.push(`invalid_dangerouslyAllowAllBuilds_value:${trimmed.slice(0, 40)}`);
        }
        mode = null;
        continue;
      } else {
        parseErrors.push('empty_dangerouslyAllowAllBuilds_value');
        mode = null;
      }
    }

    if (mode === 'onlyBuiltDependenciesFile') {
      if (indent > blockIndent) {
        onlyBuiltDependenciesFile = unquoteYamlScalar(trimmed) || '<multiline>';
        mode = null;
        continue;
      } else {
        parseErrors.push('empty_onlyBuiltDependenciesFile_value');
        mode = null;
      }
    }

    if (
      mode !== null &&
      (indent < blockIndent ||
        (indent === blockIndent && !(mode === 'onlyBuiltDependencies' && /^\s*-(?:\s|$)/.test(cleaned))))
    ) {
      mode = null;
    }

    if (indent === 0 && mode === null) {
      sawTopKey = true;
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        parseErrors.push('unsupported_root_flow_document');
        continue;
      }
      const colonIdx = findYamlKeyColon(trimmed);
      if (colonIdx <= 0) {
        parseErrors.push(`unsupported_col0_workspace_line:${trimmed.slice(0, 40)}`);
        continue;
      }
      const rawKeyToken = trimmed.slice(0, colonIdx).trim();
      if (!isCleanWorkspaceTopKey(rawKeyToken)) {
        parseErrors.push(`unsupported_col0_workspace_key:${rawKeyToken.slice(0, 40)}`);
        continue;
      }
      const keyName = unquoteYamlScalar(rawKeyToken);
      const keyVal = trimmed.slice(colonIdx + 1).trim();
      if (seenTopKeys.has(keyName)) {
        parseErrors.push(`duplicate_top_level_key:${keyName}`);
        continue;
      }
      seenTopKeys.add(keyName);

      if (keyName === 'dangerouslyAllowAllBuilds') {
        if (!keyVal) {
          mode = 'dangerouslyAllowAllBuilds';
          blockIndent = 0;
        } else if (hasDoubleQuoteEscape(keyVal) || hasMisplacedQuotes(keyVal)) {
          parseErrors.push(`escaped_yaml_value_unsupported:${keyVal.slice(0, 40)}`);
        } else {
          const normalizedVal = unquoteYamlScalar(keyVal).toLowerCase();
          if (normalizedVal === 'true') {
            dangerouslyAllowAllBuilds = true;
          } else if (normalizedVal !== 'false') {
            parseErrors.push(`invalid_dangerouslyAllowAllBuilds_value:${keyVal.slice(0, 40)}`);
          }
        }
        continue;
      }

      if (keyName === 'onlyBuiltDependenciesFile') {
        if (!keyVal) {
          mode = 'onlyBuiltDependenciesFile';
          blockIndent = 0;
        } else if (hasDoubleQuoteEscape(keyVal) || hasMisplacedQuotes(keyVal)) {
          parseErrors.push(`escaped_yaml_value_unsupported:${keyVal.slice(0, 40)}`);
        } else {
          onlyBuiltDependenciesFile = unquoteYamlScalar(keyVal) || keyVal;
        }
        continue;
      }

      // B5: Flag any `neverBuiltDependencies` setting in pnpm-workspace.yaml
      if (keyName === 'neverBuiltDependencies') {
        hasNeverBuiltDependencies = true;
        continue;
      }

      // B5: Track `configDependencies` entries in pnpm-workspace.yaml
      if (keyName === 'configDependencies') {
        if (!keyVal) {
          mode = 'configDependencies';
          blockIndent = 0;
        } else if (keyVal.startsWith('{')) {
          const afterOpen = keyVal.slice(1);
          if (findUnquotedChar(afterOpen, '}') >= 0) {
            parseFlowMap(afterOpen, 'configDependencies');
          } else {
            mode = 'configFlow';
            flowBuf = afterOpen;
          }
        } else {
          parseErrors.push(`unrecognized_configDependencies_shape:${keyVal.slice(0, 40)}`);
        }
        continue;
      }

      if (keyName === 'onlyBuiltDependencies') {
        if (!keyVal) {
          mode = 'onlyBuiltDependencies';
          blockIndent = 0;
        } else if (keyVal.startsWith('[')) {
          const afterOpen = keyVal.slice(1);
          if (findUnquotedChar(afterOpen, ']') >= 0) {
            parseFlowList(afterOpen);
          } else {
            mode = 'onlyFlow';
            flowBuf = afterOpen;
          }
        } else {
          parseErrors.push(`unrecognized_onlyBuiltDependencies_shape:${keyVal.slice(0, 40)}`);
        }
        continue;
      }

      if (keyName === 'allowBuilds') {
        if (!keyVal) {
          mode = 'allowBuilds';
          blockIndent = 0;
        } else if (keyVal.startsWith('{')) {
          const afterOpen = keyVal.slice(1);
          if (findUnquotedChar(afterOpen, '}') >= 0) {
            parseFlowMap(afterOpen, 'allowBuilds');
          } else {
            mode = 'allowFlow';
            flowBuf = afterOpen;
          }
        } else {
          parseErrors.push(`unrecognized_allowBuilds_shape:${keyVal.slice(0, 40)}`);
        }
        continue;
      }

      continue;
    }

    if (mode === 'onlyBuiltDependencies') {
      if (/^\s*-\s*$/.test(cleaned)) {
        parseErrors.push('unsupported_multiline_onlyBuiltDependencies_item');
        continue;
      }
      const itemMatch = /^\s*-\s+(.+)$/.exec(cleaned);
      if (!itemMatch) {
        parseErrors.push(`unparseable_onlyBuiltDependencies_line:${trimmed.slice(0, 40)}`);
        continue;
      }
      const rawItem = itemMatch[1].trim();
      if (isUnsupportedYamlScalarToken(rawItem)) {
        parseErrors.push(`unparseable_onlyBuiltDependencies_item:${rawItem.slice(0, 40)}`);
        continue;
      }
      const name = unquoteYamlScalar(rawItem);
      if (!name) {
        parseErrors.push('empty_built_dependency_name');
        continue;
      }
      built.add(name);
    } else if (mode === 'allowBuilds' || mode === 'configDependencies') {
      const colonIdx = findYamlKeyColon(trimmed);
      if (colonIdx <= 0) {
        parseErrors.push(`unparseable_${mode}_line:${trimmed.slice(0, 40)}`);
        continue;
      }
      const rawKeyToken = trimmed.slice(0, colonIdx).trim();
      const keyVal = trimmed.slice(colonIdx + 1).trim();
      if (hasDoubleQuoteEscape(rawKeyToken) || hasDoubleQuoteEscape(keyVal) || hasMisplacedQuotes(rawKeyToken) || hasMisplacedQuotes(keyVal)) {
        parseErrors.push(`invalid_${mode}_token:${rawKeyToken.slice(0, 40)}`);
        continue;
      }
      const keyName = unquoteYamlScalar(rawKeyToken);
      if (!keyVal) {
        parseErrors.push(`unsupported_multiline_${mode}_value:${keyName.slice(0, 40)}`);
        continue;
      }
      const v = unquoteYamlScalar(keyVal);
      if (mode === 'allowBuilds') {
        const low = v.toLowerCase();
        if (!keyName || (low !== 'true' && low !== 'false')) {
          parseErrors.push(`invalid_allowBuilds_value:${trimmed.slice(0, 40)}`);
          continue;
        }
        if (low === 'true') built.add(keyName);
      } else {
        if (!keyName || !v) {
          parseErrors.push(`invalid_configDependencies_value:${trimmed.slice(0, 40)}`);
          continue;
        }
        configDeps.set(keyName, v);
      }
    }
  }

  if (mode === 'onlyFlow') {
    parseErrors.push('unclosed_onlyBuiltDependencies_flow_list');
  } else if (mode === 'allowFlow') {
    parseErrors.push('unclosed_allowBuilds_flow_map');
  } else if (mode === 'configFlow') {
    parseErrors.push('unclosed_configDependencies_flow_map');
  } else if (mode === 'dangerouslyAllowAllBuilds') {
    parseErrors.push('empty_dangerouslyAllowAllBuilds_value');
  } else if (mode === 'onlyBuiltDependenciesFile') {
    parseErrors.push('empty_onlyBuiltDependenciesFile_value');
  }

  return {
    built,
    configDeps,
    dangerouslyAllowAllBuilds,
    onlyBuiltDependenciesFile,
    hasNeverBuiltDependencies,
    parseErrors,
  };
}

export function extractPnpmBuiltDependencies(rawYaml) {
  return parsePnpmWorkspaceBuildPolicy(rawYaml).built;
}

/**
 * Fail-closed `.npmrc` security parser:
 * - Rejects bare `\r` (`bare_carriage_return_forbidden`) and ANY key containing `${` (`npmrc_env_interpolation_key`).
 * - Parses BOTH `key=val` AND bare `key` lines (stripping surrounding quotes around key and val).
 * - Flags `dangerously-allow-all-builds` for ANY value other than explicitly `false` (including bare key or `${VAR-true}`).
 * - Tracks `registry` / `@scope:registry` values to detect non-npmjs registry changes between base and head.
 */
export function parseNpmrcSecurity(rawNpmrc) {
  let dangerouslyAllowAllBuilds = false;
  const registries = new Map();
  const registryEntries = []; // F3: preserve EVERY registry assignment line individually (never silently overwritten by case-folding)
  const parseErrors = [];

  const text = String(rawNpmrc || '');
  if (BARE_CR_RE.test(text)) {
    parseErrors.push('bare_carriage_return_forbidden');
    return { dangerouslyAllowAllBuilds, registries, registryEntries, parseErrors };
  }

  const lines = text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

    // F3: Reject INI section headers (`[section]`) in `.npmrc`
    if (/^[ \t]*\[/.test(rawLine)) {
      parseErrors.push(`npmrc_section_header_forbidden:${trimmed.slice(0, 40)}`);
      continue;
    }

    let lineNoComment = trimmed;
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < trimmed.length; i += 1) {
      const ch = trimmed[i];
      if (inSingle) {
        if (ch === "'") inSingle = false;
        continue;
      }
      if (inDouble) {
        if (ch === '\\') {
          i += 1; // 2-char escape pair
          continue;
        }
        if (ch === '"') inDouble = false;
        continue;
      }
      if (ch === "'" && isQuoteOpenPos(trimmed, i)) {
        inSingle = true;
      } else if (ch === '"' && isQuoteOpenPos(trimmed, i)) {
        inDouble = true;
      } else if ((ch === '#' || ch === ';') && i > 0 && /[ \t]/.test(trimmed[i - 1])) {
        lineNoComment = trimmed.slice(0, i).trim();
        break;
      }
    }
    if (!lineNoComment) continue;

    const eqIdx = lineNoComment.indexOf('=');
    const rawKey = eqIdx >= 0 ? lineNoComment.slice(0, eqIdx).trim() : lineNoComment;
    const hasVal = eqIdx >= 0;
    const rawVal = hasVal ? lineNoComment.slice(eqIdx + 1).trim() : '';

    // B6 & F3: Reject ANY `.npmrc` key containing `${`, `\`, `;`, or `#`
    if (rawKey.includes('${')) {
      parseErrors.push(`npmrc_env_interpolation_key:${rawKey.slice(0, 40)}`);
      continue;
    }
    if (rawKey.includes('\\')) {
      parseErrors.push(`npmrc_escaped_key_forbidden:${rawKey.slice(0, 40)}`);
      continue;
    }
    if (rawKey.includes(';')) {
      parseErrors.push(`npmrc_semicolon_key_forbidden:${rawKey.slice(0, 40)}`);
      continue;
    }
    if (rawKey.includes('#')) {
      parseErrors.push(`npmrc_hash_key_forbidden:${rawKey.slice(0, 40)}`);
      continue;
    }

    const unquotedKey = unquoteYamlScalar(rawKey);
    if (/['"]/.test(unquotedKey)) {
      parseErrors.push(`npmrc_nested_quote_key_forbidden:${rawKey.slice(0, 40)}`);
      continue;
    }
    if (/[\[\]]/.test(unquotedKey)) {
      const hasOnlyTrailingEmptyBrackets = /\[\]$/.test(unquotedKey) && !/[\[\]]/.test(unquotedKey.slice(0, -2));
      const baseBracketKey = hasOnlyTrailingEmptyBrackets ? unquotedKey.slice(0, -2).toLowerCase() : '';
      const isForbiddenBracketKey =
        !hasOnlyTrailingEmptyBrackets ||
        baseBracketKey === 'registry' ||
        baseBracketKey.endsWith(':registry') ||
        baseBracketKey === 'dangerously-allow-all-builds';
      if (isForbiddenBracketKey) {
        parseErrors.push(`npmrc_bracket_key_forbidden:${rawKey.slice(0, 40)}`);
        continue;
      }
    }
    const key = unquotedKey.toLowerCase();
    const val = unquoteYamlScalar(rawVal);

    if (key.includes('${')) {
      parseErrors.push(`npmrc_env_interpolation_key:${key.slice(0, 40)}`);
      continue;
    }

    if (key === 'dangerously-allow-all-builds') {
      if (!hasVal || val.toLowerCase() !== 'false') {
        dangerouslyAllowAllBuilds = true;
      }
    } else if (key === 'registry' || key.endsWith(':registry')) {
      registries.set(key, val);
      registryEntries.push({ rawKey: unquotedKey, key, value: val });
    }
  }

  return { dangerouslyAllowAllBuilds, registries, registryEntries, parseErrors };
}

export function parseNpmrcDangerouslyAllowAllBuilds(rawNpmrc) {
  return parseNpmrcSecurity(rawNpmrc).dangerouslyAllowAllBuilds;
}

export function diffAddedLockfilePackages(baseMap, headMap, baseSources = null, headSources = null) {
  const added = [];
  for (const [id, entry] of headMap.entries()) {
    if (!baseMap.has(id)) {
      added.push(entry);
      continue;
    }
    // Also detect same-version integrity swaps (e.g. base pkg@1.0.0 sha512-A -> head pkg@1.0.0 sha512-B)
    if (baseSources instanceof Map && headSources instanceof Map) {
      const baseRec = baseSources.get(id);
      const headRec = headSources.get(id);
      if (baseRec && headRec) {
        const baseInts = baseRec.integritySet || new Set();
        const headInts = headRec.integritySet || new Set();
        let integrityChanged = false;
        for (const h of headInts) {
          if (!baseInts.has(h)) {
            integrityChanged = true;
            break;
          }
        }
        if (!integrityChanged && baseInts.size > 0 && headInts.size === 0 && !headRec.hasBundled) {
          integrityChanged = true;
        }
        if (integrityChanged) {
          added.push(entry);
        }
      }
    }
  }
  added.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  return added;
}

function runGit(cwd, args, { allowFail = false, rawBuffer = false } = {}) {
  try {
    const out = execFileSync('git', ['-C', cwd, ...args], {
      encoding: rawBuffer ? undefined : 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, stdout: out, stderr: '' };
  } catch (err) {
    if (allowFail) {
      return {
        ok: false,
        stdout: rawBuffer ? Buffer.alloc(0) : String(err.stdout || ''),
        stderr: String(err.stderr || err.message || ''),
      };
    }
    throw err;
  }
}

function walkFilesFallback(rootDir, curDir = rootDir, files = [], symlinks = new Set()) {
  let entries;
  try {
    entries = fs.readdirSync(curDir, { withFileTypes: true });
  } catch {
    return { files, symlinks };
  }
  for (const ent of entries) {
    if (ent.name === '.git' || ent.name === 'node_modules') continue;
    const full = path.join(curDir, ent.name);
    const rel = normalizeRelPath(path.relative(rootDir, full));
    if (ent.isSymbolicLink()) {
      symlinks.add(rel);
      files.push(rel);
    } else if (ent.isDirectory()) {
      walkFilesFallback(rootDir, full, files, symlinks);
    } else if (ent.isFile()) {
      files.push(rel);
    }
  }
  return { files, symlinks };
}

export function createRepoSnapshot(cwd, ref) {
  const resolvedCwd = path.resolve(cwd);
  if (ref === 'WORKTREE') {
    const ls = runGit(resolvedCwd, ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], {
      allowFail: true,
    });
    let files = [];
    const symlinks = new Set();
    if (ls.ok) {
      for (const rawRel of ls.stdout.split('\0').filter(Boolean)) {
        const rel = normalizeRelPath(rawRel);
        let st;
        try {
          st = fs.lstatSync(path.join(resolvedCwd, rel));
        } catch {
          continue;
        }
        if (st.isSymbolicLink()) {
          symlinks.add(rel);
          files.push(rel);
        } else if (st.isFile()) {
          files.push(rel);
        }
      }
    } else {
      const walked = walkFilesFallback(resolvedCwd);
      files = walked.files;
      for (const s of walked.symlinks) symlinks.add(s);
    }
    files = [...new Set(files)].sort();
    return {
      ok: true,
      ref: 'WORKTREE',
      files,
      symlinks,
      hasSymlinkSegment(relPath) {
        const norm = normalizeRelPath(relPath);
        if (!norm) return false;
        if (symlinks.has(norm)) return true;
        const segs = norm.split('/').filter(Boolean);
        let cur = resolvedCwd;
        let relAcc = '';
        for (const seg of segs) {
          relAcc = relAcc ? `${relAcc}/${seg}` : seg;
          if (symlinks.has(relAcc)) return true;
          cur = path.join(cur, seg);
          try {
            if (fs.lstatSync(cur).isSymbolicLink()) return true;
          } catch {
            return false;
          }
        }
        return false;
      },
      readFile(relPath) {
        const norm = normalizeRelPath(relPath);
        try {
          return { text: fs.readFileSync(path.join(resolvedCwd, norm), 'utf8'), error: null };
        } catch (err) {
          return { text: null, error: `fs_read_error:${norm}:${err.message}` };
        }
      },
      readFileBuffer(relPath) {
        const norm = normalizeRelPath(relPath);
        try {
          return { buffer: fs.readFileSync(path.join(resolvedCwd, norm)), error: null };
        } catch (err) {
          return { buffer: null, error: `fs_read_error:${norm}:${err.message}` };
        }
      },
    };
  }

  const verify = runGit(resolvedCwd, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], {
    allowFail: true,
  });
  if (!verify.ok) {
    return {
      ok: false,
      ref,
      error: `git_ref_not_found:${ref}`,
      files: [],
      symlinks: new Set(),
      hasSymlinkSegment() {
        return false;
      },
      readFile() {
        return { text: null, error: `git_ref_not_found:${ref}` };
      },
      readFileBuffer() {
        return { buffer: null, error: `git_ref_not_found:${ref}` };
      },
    };
  }

  const prefixRes = runGit(resolvedCwd, ['rev-parse', '--show-prefix'], { allowFail: true });
  const rawPrefix = prefixRes.ok ? normalizeRelPath(prefixRes.stdout.trim()) : '';
  const gitPrefix = rawPrefix ? (rawPrefix.endsWith('/') ? rawPrefix : `${rawPrefix}/`) : '';

  const ls = runGit(resolvedCwd, ['ls-tree', '-r', '-z', ref], { allowFail: true });
  if (!ls.ok) {
    return {
      ok: false,
      ref,
      error: `git_ls_tree_failed:${ref}:${ls.stderr.trim().slice(0, 120)}`,
      files: [],
      symlinks: new Set(),
      hasSymlinkSegment() {
        return false;
      },
      readFile() {
        return { text: null, error: `git_ls_tree_failed:${ref}` };
      },
      readFileBuffer() {
        return { buffer: null, error: `git_ls_tree_failed:${ref}` };
      },
    };
  }

  const files = [];
  const symlinks = new Set();
  for (const record of ls.stdout.split('\0').filter(Boolean)) {
    const tabIdx = record.indexOf('\t');
    if (tabIdx <= 0) continue;
    const meta = record.slice(0, tabIdx);
    const rel = normalizeRelPath(record.slice(tabIdx + 1));
    const mode = meta.split(' ')[0];
    if (mode === '120000') {
      symlinks.add(rel);
    }
    files.push(rel);
  }
  files.sort();

  return {
    ok: true,
    ref,
    files,
    symlinks,
    hasSymlinkSegment(relPath) {
      const norm = normalizeRelPath(relPath);
      if (!norm) return false;
      const segs = norm.split('/').filter(Boolean);
      let relAcc = '';
      for (const seg of segs) {
        relAcc = relAcc ? `${relAcc}/${seg}` : seg;
        if (symlinks.has(relAcc)) return true;
      }
      return false;
    },
    readFile(relPath) {
      const norm = normalizeRelPath(relPath);
      const show = runGit(resolvedCwd, ['show', `${ref}:${gitPrefix}${norm}`], { allowFail: true });
      if (!show.ok) {
        return { text: null, error: `git_show_failed:${ref}:${gitPrefix}${norm}` };
      }
      return { text: show.stdout, error: null };
    },
    readFileBuffer(relPath) {
      const norm = normalizeRelPath(relPath);
      const show = runGit(resolvedCwd, ['show', `${ref}:${gitPrefix}${norm}`], { allowFail: true, rawBuffer: true });
      if (!show.ok) {
        return { buffer: null, error: `git_show_failed:${ref}:${gitPrefix}${norm}` };
      }
      return { buffer: show.stdout, error: null };
    },
  };
}

export function loadBudgetCeilings(budgetFile, repoName, { explicitRepo = false } = {}) {
  if (!budgetFile) {
    return { ceilingDirect: null, ceilingLockfile: null, error: null, repoNotFound: false, matchedRepo: null };
  }
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(budgetFile, 'utf8'));
  } catch (err) {
    return {
      ceilingDirect: null,
      ceilingLockfile: null,
      error: `budget_file_read_error:${err.message}`,
      repoNotFound: false,
      matchedRepo: null,
    };
  }
  if (!isPlainObject(raw) || !isPlainObject(raw.repos)) {
    return {
      ceilingDirect: null,
      ceilingLockfile: null,
      error: 'budget_file_invalid_schema',
      repoNotFound: false,
      matchedRepo: null,
    };
  }
  if (!repoName) {
    return { ceilingDirect: null, ceilingLockfile: null, error: null, repoNotFound: false, matchedRepo: null };
  }
  const entry = raw.repos[repoName];
  if (!entry) {
    return {
      ceilingDirect: null,
      ceilingLockfile: null,
      error: null,
      repoNotFound: explicitRepo,
      matchedRepo: null,
    };
  }
  if (!isPlainObject(entry) || !isNonNegInt(entry.ceiling_direct) || !isNonNegInt(entry.ceiling_lockfile)) {
    return {
      ceilingDirect: null,
      ceilingLockfile: null,
      error: `budget_file_invalid_entry:${repoName}`,
      repoNotFound: false,
      matchedRepo: repoName,
    };
  }
  return {
    ceilingDirect: entry.ceiling_direct,
    ceilingLockfile: entry.ceiling_lockfile,
    error: null,
    repoNotFound: false,
    matchedRepo: repoName,
  };
}

function mergeSourcesInto(targetMap, sourceMap) {
  for (const [id, rec] of sourceMap.entries()) {
    if (!targetMap.has(id)) {
      targetMap.set(id, {
        id: rec.id,
        name: rec.name,
        version: rec.version,
        resolvedSet: new Set(rec.resolvedSet),
        integritySet: new Set(rec.integritySet),
        hasBundled: rec.hasBundled,
        missingIntegrity: rec.missingIntegrity,
        nonRegistryReasons: new Set(rec.nonRegistryReasons),
        firstPartyVerified: Boolean(rec.firstPartyVerified),
        firstPartyErrors: new Set(rec.firstPartyErrors || []),
      });
    } else {
      const dst = targetMap.get(id);
      for (const r of rec.resolvedSet) dst.resolvedSet.add(r);
      for (const ig of rec.integritySet) dst.integritySet.add(ig);
      if (rec.hasBundled) dst.hasBundled = true;
      if (rec.missingIntegrity) dst.missingIntegrity = true;
      for (const nr of rec.nonRegistryReasons) dst.nonRegistryReasons.add(nr);
      if (rec.firstPartyVerified) dst.firstPartyVerified = true;
      for (const fpe of rec.firstPartyErrors || []) dst.firstPartyErrors.add(fpe);
    }
  }
}

export function scanSnapshotMetrics(snapshot, { firstParty = null } = {}) {
  const direct = new Set();
  const isolatedDirect = new Set();
  const manifestsScanned = [];
  const lockfilesScanned = [];
  const lockfilePackages = new Map();
  const lockfileSourcesByFile = new Map();
  const allLockfileSources = new Map();
  const npmInstallScripts = new Map();
  const pnpmBuiltDepsUnion = new Set();
  const pnpmBuiltDepFiles = new Map();
  const pnpmConfigDeps = new Map(); // pkgName -> spec
  const pnpmConfigDepFiles = new Map(); // pkgName -> Set<file>
  const neverBuiltDependenciesFiles = new Set();
  const dangerouslyAllowAllBuildsFiles = new Set();
  const onlyBuiltDependenciesFiles = new Map();
  const pnpmBuildPolicyErrors = [];
  const npmrcRegistriesByFile = new Map();
  const npmrcParseErrors = [];
  const packageJsonManifests = new Map();
  const unsupportedLockfiles = new Map();
  const unsupportedNpmLockV1Files = new Set();
  const symlinkSecurityFiles = new Set();
  let lockfileEntries = 0;
  let rawLockfileEntries = 0;
  let isolatedToolEntries = 0;
  const parseErrors = [];

  const symlinks = snapshot.symlinks || new Set();

  const recordPnpmBuilt = (pkgName, file) => {
    pnpmBuiltDepsUnion.add(pkgName);
    if (!pnpmBuiltDepFiles.has(pkgName)) pnpmBuiltDepFiles.set(pkgName, new Set());
    pnpmBuiltDepFiles.get(pkgName).add(file);
  };

  const recordPnpmConfigDep = (pkgName, spec, file) => {
    pnpmConfigDeps.set(pkgName, spec);
    if (!pnpmConfigDepFiles.has(pkgName)) pnpmConfigDepFiles.set(pkgName, new Set());
    pnpmConfigDepFiles.get(pkgName).add(file);
  };

  for (const rel of snapshot.files) {
    if (isAlwaysSkippedPath(rel)) continue;

    const base = path.posix.basename(rel);
    const isIgnoredForBudget = isIgnoredPath(rel);
    const isIsolated = isIsolatedToolPath(rel);

    if (symlinks.has(rel) && SECURITY_RELEVANT_BASENAMES.has(base)) {
      symlinkSecurityFiles.add(rel);
      continue;
    }

    if (UNSUPPORTED_LOCKFILE_BASENAMES.has(base)) {
      const raw = snapshot.readFileBuffer ? snapshot.readFileBuffer(rel) : { buffer: null };
      if (raw.buffer) {
        unsupportedLockfiles.set(rel, sha256Hex(raw.buffer));
      } else {
        const { text } = snapshot.readFile(rel);
        unsupportedLockfiles.set(rel, sha256Hex(text ?? ''));
      }
      continue;
    }

    if (base === '.npmrc') {
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      const npmrc = parseNpmrcSecurity(text);
      if (npmrc.dangerouslyAllowAllBuilds) {
        dangerouslyAllowAllBuildsFiles.add(rel);
      }
      if (npmrc.registryEntries.length > 0) {
        npmrcRegistriesByFile.set(rel, npmrc.registryEntries);
      }
      for (const reason of npmrc.parseErrors) {
        npmrcParseErrors.push({ file: rel, reason });
      }
      continue;
    }

    if (base === 'package.json') {
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      let pj;
      try {
        pj = JSON.parse(text);
      } catch (err) {
        parseErrors.push(`manifest_parse_err:${rel}:${err.message}`);
        continue;
      }
      if (!isPlainObject(pj)) {
        parseErrors.push(`manifest_not_dict:${rel}`);
        continue;
      }
      packageJsonManifests.set(rel, pj);

      if (isPlainObject(pj.pnpm)) {
        if (pj.pnpm.dangerouslyAllowAllBuilds !== undefined && pj.pnpm.dangerouslyAllowAllBuilds !== false) {
          dangerouslyAllowAllBuildsFiles.add(rel);
        }
        if (pj.pnpm.onlyBuiltDependenciesFile !== undefined && pj.pnpm.onlyBuiltDependenciesFile !== null && pj.pnpm.onlyBuiltDependenciesFile !== '') {
          onlyBuiltDependenciesFiles.set(rel, String(pj.pnpm.onlyBuiltDependenciesFile));
        }
        if (pj.pnpm.neverBuiltDependencies !== undefined) {
          neverBuiltDependenciesFiles.add(rel);
        }
        if (pj.pnpm.configDependencies !== undefined) {
          if (isPlainObject(pj.pnpm.configDependencies)) {
            for (const [k, v] of Object.entries(pj.pnpm.configDependencies)) {
              recordPnpmConfigDep(k, String(v), `${rel}#pnpm.configDependencies`);
            }
          } else {
            pnpmBuildPolicyErrors.push({
              file: rel,
              reason: 'invalid_package_json_configDependencies_type',
            });
          }
        }
        if (pj.pnpm.onlyBuiltDependencies !== undefined) {
          if (Array.isArray(pj.pnpm.onlyBuiltDependencies)) {
            for (const x of pj.pnpm.onlyBuiltDependencies) {
              if (typeof x === 'string' && x.trim()) {
                recordPnpmBuilt(x.trim(), `${rel}#pnpm.onlyBuiltDependencies`);
              } else {
                pnpmBuildPolicyErrors.push({
                  file: rel,
                  reason: 'invalid_package_json_onlyBuiltDependencies_item',
                });
              }
            }
          } else {
            pnpmBuildPolicyErrors.push({
              file: rel,
              reason: 'invalid_package_json_onlyBuiltDependencies_type',
            });
          }
        }
        if (pj.pnpm.allowBuilds !== undefined) {
          if (isPlainObject(pj.pnpm.allowBuilds)) {
            for (const [k, v] of Object.entries(pj.pnpm.allowBuilds)) {
              if (v === true) {
                recordPnpmBuilt(k, `${rel}#pnpm.allowBuilds`);
              } else if (v !== false) {
                pnpmBuildPolicyErrors.push({
                  file: rel,
                  reason: `invalid_package_json_allowBuilds_value:${k}`,
                });
              }
            }
          } else {
            pnpmBuildPolicyErrors.push({
              file: rel,
              reason: 'invalid_package_json_allowBuilds_type',
            });
          }
        }
      }

      if (!isIgnoredForBudget) {
        manifestsScanned.push(rel);
        const targetSet = isIsolated ? isolatedDirect : direct;
        for (const sec of ['dependencies', 'devDependencies']) {
          const blk = pj[sec];
          if (isPlainObject(blk)) {
            for (const k of Object.keys(blk)) {
              targetSet.add(`npm:${k}`);
            }
          }
        }
      }
    } else if (base === 'Cargo.toml') {
      if (isIgnoredForBudget) continue;
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      manifestsScanned.push(rel);
      for (const dep of countCargoTomlDirect(text)) direct.add(dep);
    } else if (base === 'pyproject.toml') {
      if (isIgnoredForBudget) continue;
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      manifestsScanned.push(rel);
      for (const dep of countPyprojectDirect(text)) direct.add(dep);
    } else if (base === 'go.mod') {
      if (isIgnoredForBudget) continue;
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      manifestsScanned.push(rel);
      for (const dep of countGomodDirect(text)) direct.add(dep);
    } else if (base === 'package-lock.json') {
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      const { count, error: perr } = countNpmLockPackages(text, { collapseNativeStubs: true });
      const { count: rawCnt } = countNpmLockPackages(text, { collapseNativeStubs: false });
      if (perr) {
        parseErrors.push(`${rel}:${perr}`);
        continue;
      }

      const { packages, sources, unsupportedVersion } = extractNpmLockPackages(text, {
        snapshot,
        lockfilePath: rel,
        firstParty,
      });
      if (unsupportedVersion) {
        unsupportedNpmLockV1Files.add(rel);
      } else {
        for (const [id, entry] of packages.entries()) {
          if (!lockfilePackages.has(id)) lockfilePackages.set(id, entry);
        }
        lockfileSourcesByFile.set(rel, sources);
        mergeSourcesInto(allLockfileSources, sources);
        const { packages: installPkgs } = extractNpmInstallScriptPackages(text);
        npmInstallScripts.set(rel, installPkgs);
      }

      if (!isIgnoredForBudget) {
        lockfilesScanned.push(rel);
        if (isIsolated) {
          isolatedToolEntries += count;
        } else {
          lockfileEntries += count;
          rawLockfileEntries += rawCnt;
        }
      }
    } else if (base === 'pnpm-lock.yaml') {
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      const { packages, sources, parseErrors: pnpmErrs } = extractPnpmLockDetails(text, {
        snapshot,
        lockfilePath: rel,
        firstParty,
      });
      for (const pe of pnpmErrs) {
        parseErrors.push(`${rel}:${pe}`);
      }
      for (const [id, entry] of packages.entries()) {
        if (!lockfilePackages.has(id)) lockfilePackages.set(id, entry);
      }
      lockfileSourcesByFile.set(rel, sources);
      mergeSourcesInto(allLockfileSources, sources);

      if (!isIgnoredForBudget) {
        lockfilesScanned.push(rel);
        const count = countPnpmLockPackages(text, { collapseNativeStubs: true });
        const rawCnt = countPnpmLockPackages(text, { collapseNativeStubs: false });
        if (isIsolated) {
          isolatedToolEntries += count;
        } else {
          lockfileEntries += count;
          rawLockfileEntries += rawCnt;
        }
      }
    } else if (base === 'pnpm-workspace.yaml') {
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      const policy = parsePnpmWorkspaceBuildPolicy(text);
      for (const pkgName of policy.built) {
        recordPnpmBuilt(pkgName, rel);
      }
      for (const [k, v] of policy.configDeps.entries()) {
        recordPnpmConfigDep(k, v, rel);
      }
      if (policy.hasNeverBuiltDependencies) {
        neverBuiltDependenciesFiles.add(rel);
      }
      if (policy.dangerouslyAllowAllBuilds) {
        dangerouslyAllowAllBuildsFiles.add(rel);
      }
      if (policy.onlyBuiltDependenciesFile) {
        onlyBuiltDependenciesFiles.set(rel, policy.onlyBuiltDependenciesFile);
      }
      for (const reason of policy.parseErrors) {
        pnpmBuildPolicyErrors.push({ file: rel, reason });
      }
    } else if (base === 'Cargo.lock' || base === 'uv.lock') {
      if (isIgnoredForBudget) continue;
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      lockfilesScanned.push(rel);
      const c = (text.match(/^\[\[package\]\]/gm) || []).length;
      lockfileEntries += c;
      rawLockfileEntries += c;
    } else if (base === 'go.sum') {
      if (isIgnoredForBudget) continue;
      const { text, error } = snapshot.readFile(rel);
      if (error || text === null) {
        parseErrors.push(error || `missing:${rel}`);
        continue;
      }
      lockfilesScanned.push(rel);
      const c = countGosumEntries(text);
      lockfileEntries += c;
      rawLockfileEntries += c;
    }
  }

  return {
    directDeps: direct.size,
    isolatedToolDirectDeps: isolatedDirect.size,
    lockfileEntries,
    rawLockfileEntries,
    isolatedToolEntries,
    manifestsCount: manifestsScanned.length,
    lockfilesCount: lockfilesScanned.length,
    lockfilePackages,
    lockfileSourcesByFile,
    allLockfileSources,
    npmInstallScripts,
    pnpmBuiltDepsUnion,
    pnpmBuiltDepFiles,
    pnpmConfigDeps,
    pnpmConfigDepFiles,
    neverBuiltDependenciesFiles,
    dangerouslyAllowAllBuildsFiles,
    onlyBuiltDependenciesFiles,
    pnpmBuildPolicyErrors,
    npmrcRegistriesByFile,
    npmrcParseErrors,
    packageJsonManifests,
    unsupportedLockfiles,
    unsupportedNpmLockV1Files,
    symlinkSecurityFiles,
    parseErrors,
  };
}

function extractNpmAliasTarget(spec) {
  const s = String(spec || '').trim();
  if (!s.startsWith('npm:')) return null;
  const body = s.slice(4).trim();
  if (!body) return null;
  const atIdx = body.startsWith('@') ? body.indexOf('@', 1) : body.indexOf('@');
  return atIdx > 0 ? body.slice(0, atIdx) : body;
}

export function checkRetiredPackages(headManifests, baseManifests, retiredSet, allowRetiredSet) {
  const activeRetired = new Set([...retiredSet].filter((pkg) => pkg && !allowRetiredSet.has(pkg)));
  if (activeRetired.size === 0) return [];

  const findings = [];
  const sections = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];

  for (const [file, pj] of headManifests.entries()) {
    const basePj = baseManifests ? baseManifests.get(file) : null;
    for (const section of sections) {
      const blk = pj[section];
      if (!isPlainObject(blk)) continue;
      const baseBlk = basePj && isPlainObject(basePj[section]) ? basePj[section] : null;
      for (const [pkg, spec] of Object.entries(blk)) {
        const specStr = String(spec ?? '');
        const aliasTarget = extractNpmAliasTarget(specStr);
        const matchedDirect = activeRetired.has(pkg);
        const matchedAlias = aliasTarget && activeRetired.has(aliasTarget) && aliasTarget !== pkg;
        if (!matchedDirect && !matchedAlias) continue;

        const targetPkg = matchedDirect ? pkg : aliasTarget;
        const newlyAdded = !(baseBlk && Object.prototype.hasOwnProperty.call(baseBlk, pkg));
        const cleanPkg = sanitizeText(pkg);
        const cleanTarget = sanitizeText(targetPkg);
        const cleanSpec = sanitizeText(specStr);
        const aliasNote = matchedAlias ? ` via alias "${cleanPkg}"` : '';

        findings.push({
          check: 'retired_packages',
          code: 'retired_package_present',
          severity: 'error',
          file,
          section,
          package: targetPkg,
          alias: matchedAlias ? pkg : undefined,
          spec: specStr,
          newlyAdded,
          detail: `Retired package "${cleanTarget}" (${cleanSpec})${aliasNote} ${newlyAdded ? 'introduced' : 'present'} in ${sanitizeText(file)} (${section})`,
        });
      }
    }
  }
  findings.sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.package.localeCompare(b.package) ||
      String(a.alias || '').localeCompare(String(b.alias || '')),
  );
  return findings;
}

export function checkNewInstallScripts(baseMetrics, headMetrics) {
  const findings = [];

  const baseNpmInstallNames = new Set();
  for (const pkgs of baseMetrics.npmInstallScripts.values()) {
    for (const name of pkgs.keys()) baseNpmInstallNames.add(name);
  }
  const reportedNpm = new Set();
  for (const [file, headPkgs] of headMetrics.npmInstallScripts.entries()) {
    for (const [name, info] of headPkgs.entries()) {
      if (!baseNpmInstallNames.has(name) && !reportedNpm.has(`${file}\0${name}`)) {
        reportedNpm.add(`${file}\0${name}`);
        findings.push({
          check: 'install_scripts',
          code: 'new_has_install_script',
          severity: 'error',
          file,
          package: name,
          version: info.version,
          detail: `New install-script package "${sanitizeText(name)}@${sanitizeText(info.version)}" (hasInstallScript/scripts) in ${sanitizeText(file)}`,
        });
      }
    }
  }

  for (const name of headMetrics.pnpmBuiltDepsUnion) {
    if (!baseMetrics.pnpmBuiltDepsUnion.has(name)) {
      const files = [...(headMetrics.pnpmBuiltDepFiles.get(name) || [])].sort();
      const fileLabel = files.join(', ') || 'pnpm-workspace.yaml';
      findings.push({
        check: 'install_scripts',
        code: 'new_only_built_dependency',
        severity: 'error',
        file: fileLabel,
        package: name,
        detail: `New pnpm built dependency "${sanitizeText(name)}" added in ${sanitizeText(fileLabel)}`,
      });
    }
  }

  // B5: Flag newly added or changed `configDependencies`
  for (const [name, spec] of [...headMetrics.pnpmConfigDeps.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const prev = baseMetrics.pnpmConfigDeps.get(name);
    if (prev !== spec) {
      const files = [...(headMetrics.pnpmConfigDepFiles.get(name) || [])].sort();
      const fileLabel = files.join(', ') || 'pnpm-workspace.yaml';
      findings.push({
        check: 'install_scripts',
        code: 'pnpm_config_dependencies_changed',
        severity: 'error',
        file: fileLabel,
        package: name,
        detail: `pnpm configDependency "${sanitizeText(name)}" (${sanitizeText(spec)}) ${prev === undefined ? 'added' : 'changed'} in ${sanitizeText(fileLabel)}`,
      });
    }
  }

  // B5: Flag any `neverBuiltDependencies` setting
  for (const file of [...headMetrics.neverBuiltDependenciesFiles].sort()) {
    findings.push({
      check: 'install_scripts',
      code: 'pnpm_never_built_dependencies',
      severity: 'error',
      file,
      detail: `Forbidden "neverBuiltDependencies" setting detected in ${sanitizeText(file)}`,
    });
  }

  for (const file of [...headMetrics.dangerouslyAllowAllBuildsFiles].sort()) {
    findings.push({
      check: 'install_scripts',
      code: 'dangerously_allow_all_builds',
      severity: 'error',
      file,
      detail: `Forbidden build-script bypass ("dangerouslyAllowAllBuilds" / "dangerously-allow-all-builds") detected in ${sanitizeText(file)}`,
    });
  }

  for (const [file, target] of [...headMetrics.onlyBuiltDependenciesFiles.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    findings.push({
      check: 'install_scripts',
      code: 'only_built_dependencies_file',
      severity: 'error',
      file,
      detail: `External pnpm build-script allowlist "onlyBuiltDependenciesFile" (${sanitizeText(target)}) is forbidden in ${sanitizeText(file)}`,
    });
  }

  for (const err of headMetrics.pnpmBuildPolicyErrors) {
    findings.push({
      check: 'install_scripts',
      code: 'pnpm_built_deps_parse_error',
      severity: 'error',
      file: err.file,
      detail: `Unparseable pnpm build-script policy in ${sanitizeText(err.file)}: ${sanitizeText(err.reason)}`,
    });
  }

  findings.sort(
    (a, b) =>
      String(a.file || '').localeCompare(String(b.file || '')) ||
      String(a.package || '').localeCompare(String(b.package || '')) ||
      a.code.localeCompare(b.code),
  );
  return findings;
}

export function checkLockfileIntegrity(baseMetrics, headMetrics) {
  const findings = [];

  for (const file of [...headMetrics.symlinkSecurityFiles].sort()) {
    findings.push({
      check: 'lockfile_integrity',
      code: 'symlink_file_rejected',
      severity: 'error',
      file,
      detail: `Symlinked manifest/lockfile "${sanitizeText(file)}" is forbidden (fail-closed)`,
    });
  }

  for (const file of [...headMetrics.unsupportedNpmLockV1Files].sort()) {
    findings.push({
      check: 'lockfile_integrity',
      code: 'unsupported_lockfile_version',
      severity: 'error',
      file,
      detail: `Unsupported npm lockfile "${sanitizeText(file)}" (requires lockfileVersion 2 or 3 with "packages" map)`,
    });
  }

  // B1 & B6: Surface `.npmrc` parse errors (bare CR, `${...}` env interpolation keys)
  for (const err of headMetrics.npmrcParseErrors) {
    findings.push({
      check: 'lockfile_integrity',
      code: 'npmrc_parse_error',
      severity: 'error',
      file: err.file,
      detail: `Invalid .npmrc policy in ${sanitizeText(err.file)}: ${sanitizeText(err.reason)}`,
    });
  }

  for (const [file, headHash] of [...headMetrics.unsupportedLockfiles.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    if (!baseMetrics.unsupportedLockfiles.has(file)) {
      findings.push({
        check: 'lockfile_integrity',
        code: 'unsupported_lockfile_added',
        severity: 'error',
        file,
        detail: `Unsupported lockfile "${sanitizeText(file)}" added (only package-lock.json and pnpm-lock.yaml are audited)`,
      });
    } else if (baseMetrics.unsupportedLockfiles.get(file) !== headHash) {
      findings.push({
        check: 'lockfile_integrity',
        code: 'unsupported_lockfile_modified',
        severity: 'error',
        file,
        detail: `Unsupported lockfile "${sanitizeText(file)}" modified (only package-lock.json and pnpm-lock.yaml are audited)`,
      });
    }
  }

  // F3: Check EVERY registry assignment line individually (never silently overwritten by later mixed-case lines)
  for (const [file, headRegEntries] of headMetrics.npmrcRegistriesByFile.entries()) {
    const baseRegEntries = baseMetrics.npmrcRegistriesByFile.get(file) || [];
    const baseExactPairs = new Set(baseRegEntries.map((e) => `${e.rawKey}=${e.value}`));
    for (const entry of headRegEntries) {
      if (isAllowedRegistryBaseUrl(entry.value)) continue;
      if (baseExactPairs.has(`${entry.rawKey}=${entry.value}`)) continue;
      findings.push({
        check: 'lockfile_integrity',
        code: 'non_registry_npmrc_change',
        severity: 'error',
        file,
        detail: `Non-npmjs registry "${sanitizeText(entry.rawKey)}=${sanitizeText(entry.value)}" added or changed in ${sanitizeText(file)}`,
      });
    }
  }

  for (const [file, headSources] of headMetrics.lockfileSourcesByFile.entries()) {
    const baseFileSources = baseMetrics.lockfileSourcesByFile.get(file) || baseMetrics.allLockfileSources;

    for (const [id, headRec] of headSources.entries()) {
      const baseRec = baseFileSources.get(id) || baseMetrics.allLockfileSources.get(id);

      if (!baseRec) {
        if (headRec.nonRegistryReasons.size > 0) {
          const reasons = [...headRec.nonRegistryReasons].sort().map(sanitizeText).join('; ');
          findings.push({
            check: 'lockfile_integrity',
            code: 'non_registry_package_source',
            severity: 'error',
            file,
            package: headRec.name,
            version: headRec.version,
            detail: `Newly added package "${sanitizeText(id)}" in ${sanitizeText(file)} failed source verification (${reasons})`,
          });
        }
        // B6: Require non-empty `integrity` on every newly added non-bundled npm registry package
        if (headRec.missingIntegrity) {
          findings.push({
            check: 'lockfile_integrity',
            code: 'missing_package_integrity',
            severity: 'error',
            file,
            package: headRec.name,
            version: headRec.version,
            detail: `Newly added non-bundled package "${sanitizeText(id)}" in ${sanitizeText(file)} is missing required "integrity" hash`,
          });
        }
        continue;
      }

      const newNonReg = [...headRec.nonRegistryReasons].filter((r) => !baseRec.nonRegistryReasons.has(r));
      const headFirstPartyErrors = [...(headRec.firstPartyErrors || [])];
      const mergedReasons = [...new Set([...newNonReg, ...headFirstPartyErrors])].sort();
      if (mergedReasons.length > 0) {
        findings.push({
          check: 'lockfile_integrity',
          code: 'non_registry_package_source',
          severity: 'error',
          file,
          package: headRec.name,
          version: headRec.version,
          detail: `Existing package "${sanitizeText(id)}" in ${sanitizeText(file)} failed source verification (${mergedReasons.map(sanitizeText).join('; ')})`,
        });
      }

      if (baseRec.integritySet.size > 0) {
        const changedIntegrities = [...headRec.integritySet].filter((h) => !baseRec.integritySet.has(h));
        if (changedIntegrities.length > 0) {
          findings.push({
            check: 'lockfile_integrity',
            code: 'lockfile_source_tampered',
            severity: 'error',
            file,
            package: headRec.name,
            version: headRec.version,
            detail: `Existing package "${sanitizeText(id)}" in ${sanitizeText(file)} changed integrity hash without version change`,
          });
        } else if (headRec.integritySet.size === 0 && !headRec.hasBundled) {
          findings.push({
            check: 'lockfile_integrity',
            code: 'lockfile_source_tampered',
            severity: 'error',
            file,
            package: headRec.name,
            version: headRec.version,
            detail: `Existing package "${sanitizeText(id)}" in ${sanitizeText(file)} removed integrity hash without version change`,
          });
        }
      }

      if (baseRec.resolvedSet.size > 0) {
        const changedResolved = [...headRec.resolvedSet].filter((r) => !baseRec.resolvedSet.has(r));
        if (changedResolved.length > 0) {
          findings.push({
            check: 'lockfile_integrity',
            code: 'lockfile_source_tampered',
            severity: 'error',
            file,
            package: headRec.name,
            version: headRec.version,
            detail: `Existing package "${sanitizeText(id)}" in ${sanitizeText(file)} changed resolved URL to "${sanitizeText(changedResolved[0])}" without version change`,
          });
        }
      }
    }
  }

  findings.sort(
    (a, b) =>
      String(a.file || '').localeCompare(String(b.file || '')) ||
      String(a.package || '').localeCompare(String(b.package || '')) ||
      a.code.localeCompare(b.code),
  );
  return findings;
}

async function fetchWithRetry(
  fetchFn,
  url,
  init,
  { timeoutMs = DEFAULT_TIMEOUT_MS, maxRetries = DEFAULT_MAX_RETRIES, retryDelayMs = DEFAULT_RETRY_DELAY_MS } = {},
) {
  let lastErr = null;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      const res = await fetchFn(url, {
        ...init,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok || (res.status < 500 && res.status !== 429)) {
        return { ok: true, res };
      }
      lastErr = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    if (attempt < maxRetries && retryDelayMs > 0) {
      await delay(retryDelayMs * (attempt + 1));
    }
  }
  const reason =
    lastErr?.name === 'TimeoutError' ? `timeout (${timeoutMs}ms)` : String(lastErr?.message || lastErr || 'fetch_error');
  return { ok: false, reason };
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  const maxWorkers = Math.max(1, Math.min(limit, items.length || 1));
  let nextIdx = 0;

  async function loop() {
    while (nextIdx < items.length) {
      const idx = nextIdx;
      nextIdx += 1;
      results[idx] = await worker(items[idx], idx);
    }
  }

  await Promise.all(Array.from({ length: maxWorkers }, () => loop()));
  return results;
}

export async function checkSoakGate(
  addedPackages,
  {
    minAgeHours = DEFAULT_MIN_AGE_HOURS,
    concurrency = DEFAULT_CONCURRENCY,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
    nowMs = Date.now(),
    fetchFn = globalThis.fetch,
    registryBaseUrl = 'https://registry.npmjs.org',
    mode = 'observe',
  } = {},
) {
  const findings = [];
  const networkWarnings = [];
  if (!addedPackages || addedPackages.length === 0) {
    return { findings, networkWarnings, checkedCount: 0 };
  }

  const byPkg = new Map();
  for (const entry of addedPackages) {
    if (!byPkg.has(entry.name)) byPkg.set(entry.name, []);
    byPkg.get(entry.name).push(entry.version);
  }
  const uniqueNames = [...byPkg.keys()];

  const responses = await runWithConcurrency(uniqueNames, concurrency, async (pkgName) => {
    const url = `${registryBaseUrl.replace(/\/+$/, '')}/${encodeURIComponent(pkgName)}`;
    const fetched = await fetchWithRetry(
      fetchFn,
      url,
      { method: 'GET', headers: { accept: 'application/json' } },
      { timeoutMs, maxRetries, retryDelayMs },
    );
    if (!fetched.ok) {
      return { pkgName, ok: false, reason: fetched.reason };
    }
    if (!fetched.res.ok) {
      return { pkgName, ok: false, reason: `HTTP ${fetched.res.status}` };
    }
    try {
      const data = await fetched.res.json();
      return { pkgName, ok: true, data };
    } catch (err) {
      return { pkgName, ok: false, reason: `json_parse_error:${err.message}` };
    }
  });

  const networkSeverity = mode === 'enforce' ? 'error' : 'warning';

  for (const res of responses) {
    const versions = byPkg.get(res.pkgName) || [];
    if (!res.ok) {
      for (const version of versions) {
        const warn = {
          check: 'soak_gate',
          package: res.pkgName,
          version,
          reason: res.reason,
        };
        networkWarnings.push(warn);
        findings.push({
          check: 'soak_gate',
          code: 'soak_network_error',
          severity: networkSeverity,
          package: res.pkgName,
          version,
          detail: `Failed to fetch npm publish timestamp for "${sanitizeText(res.pkgName)}@${sanitizeText(version)}": ${sanitizeText(res.reason)}`,
        });
      }
      continue;
    }

    const timeMap = isPlainObject(res.data?.time) ? res.data.time : null;
    for (const version of versions) {
      const publishedAt = timeMap && typeof timeMap[version] === 'string' ? timeMap[version] : null;
      const publishedMs = publishedAt ? Date.parse(publishedAt) : Number.NaN;
      if (!publishedAt || Number.isNaN(publishedMs)) {
        const warn = {
          check: 'soak_gate',
          package: res.pkgName,
          version,
          reason: 'missing_publish_timestamp',
        };
        networkWarnings.push(warn);
        findings.push({
          check: 'soak_gate',
          code: 'soak_timestamp_missing',
          severity: networkSeverity,
          package: res.pkgName,
          version,
          detail: `Missing npm publish timestamp for "${sanitizeText(res.pkgName)}@${sanitizeText(version)}"`,
        });
        continue;
      }

      const ageHours = (nowMs - publishedMs) / 3_600_000;
      if (ageHours < minAgeHours) {
        findings.push({
          check: 'soak_gate',
          code: 'package_too_fresh',
          severity: 'error',
          package: res.pkgName,
          version,
          publishedAt,
          ageHours: Number(ageHours.toFixed(2)),
          minAgeHours,
          detail: `"${sanitizeText(res.pkgName)}@${sanitizeText(version)}" published ${ageHours.toFixed(1)}h ago (< ${minAgeHours}h soak gate; ${sanitizeText(publishedAt)})`,
        });
      }
    }
  }

  return { findings, networkWarnings, checkedCount: addedPackages.length };
}

export async function checkOsvGate(
  addedPackages,
  {
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
    maxPages = OSV_MAX_PAGES,
    fetchFn = globalThis.fetch,
    osvUrl = 'https://api.osv.dev/v1/querybatch',
    mode = 'observe',
  } = {},
) {
  const findings = [];
  const networkWarnings = [];
  if (!addedPackages || addedPackages.length === 0) {
    return { findings, networkWarnings, checkedCount: 0 };
  }

  const networkSeverity = mode === 'enforce' ? 'error' : 'warning';
  const vulnIdsByPkg = new Map();

  const queryBatch = async (pendingItems) => {
    const body = JSON.stringify({
      queries: pendingItems.map(({ name, version, pageToken }) => {
        const q = { package: { name, ecosystem: 'npm' }, version };
        if (pageToken) q.page_token = pageToken;
        return q;
      }),
    });

    const fetched = await fetchWithRetry(
      fetchFn,
      osvUrl,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body,
      },
      { timeoutMs, maxRetries, retryDelayMs },
    );

    if (!fetched.ok) {
      return { ok: false, reason: fetched.reason };
    }
    if (!fetched.res.ok) {
      return { ok: false, reason: `HTTP ${fetched.res.status}` };
    }
    let data;
    try {
      data = await fetched.res.json();
    } catch (err) {
      return { ok: false, reason: `json_parse_error:${err.message}` };
    }
    if (!isPlainObject(data) || !Array.isArray(data.results) || data.results.length !== pendingItems.length) {
      return { ok: false, reason: 'malformed_osv_batch_response' };
    }
    return { ok: true, results: data.results };
  };

  for (let offset = 0; offset < addedPackages.length; offset += OSV_BATCH_SIZE) {
    let pending = addedPackages.slice(offset, offset + OSV_BATCH_SIZE).map((p) => ({
      name: p.name,
      version: p.version,
      pageToken: '',
    }));

    let page = 0;
    while (pending.length > 0 && page < maxPages) {
      page += 1;
      const res = await queryBatch(pending);
      if (!res.ok) {
        networkWarnings.push({
          check: 'osv_gate',
          batchOffset: offset,
          batchSize: pending.length,
          page,
          reason: res.reason,
        });
        findings.push({
          check: 'osv_gate',
          code: 'osv_network_error',
          severity: networkSeverity,
          detail: `OSV querybatch failed for ${pending.length} package(s) (page ${page}): ${sanitizeText(res.reason)}`,
        });
        pending = [];
        break;
      }

      const nextPending = [];
      for (let i = 0; i < pending.length; i += 1) {
        const item = pending[i];
        const result = res.results[i];
        const vulns = Array.isArray(result?.vulns) ? result.vulns : [];
        const key = `${item.name}@${item.version}`;
        for (const v of vulns) {
          if (typeof v?.id === 'string' && v.id.trim()) {
            if (!vulnIdsByPkg.has(key)) vulnIdsByPkg.set(key, { name: item.name, version: item.version, ids: new Set() });
            vulnIdsByPkg.get(key).ids.add(v.id.trim());
          }
        }
        const nextToken = typeof result?.next_page_token === 'string' ? result.next_page_token.trim() : '';
        if (nextToken) {
          nextPending.push({ name: item.name, version: item.version, pageToken: nextToken });
        }
      }
      pending = nextPending;
    }

    if (pending.length > 0) {
      networkWarnings.push({
        check: 'osv_gate',
        batchOffset: offset,
        batchSize: pending.length,
        reason: 'osv_pagination_truncated',
      });
      findings.push({
        check: 'osv_gate',
        code: 'osv_pagination_truncated',
        severity: networkSeverity,
        detail: `OSV pagination exceeded ${maxPages} page(s) for ${pending.length} package(s); results may be incomplete`,
      });
    }
  }

  for (const { name, version, ids } of vulnIdsByPkg.values()) {
    const sortedIds = [...ids].sort();
    findings.push({
      check: 'osv_gate',
      code: 'osv_vulnerability',
      severity: 'error',
      package: name,
      version,
      vulns: sortedIds,
      detail: `"${sanitizeText(name)}@${sanitizeText(version)}" has ${sortedIds.length} OSV vulnerabilit${sortedIds.length === 1 ? 'y' : 'ies'}: ${sortedIds.map(sanitizeText).join(', ')}`,
    });
  }

  return { findings, networkWarnings, checkedCount: addedPackages.length };
}

/**
 * Check #7: Cryptographic ECDSA Signature + Integrity + SLSA Provenance Regression Gate.
 *
 * Verifies every newly added/changed (including same-version integrity-swapped) lockfile
 * (name, version) against npm's official ECDSA registry keys and registry `dist` metadata,
 * blocking on:
 *   - INVALID_NPM_SIGNATURE (cryptographic verify failed or unknown keyid)
 *   - MISSING_NPM_SIGNATURE (no dist.signatures present)
 *   - EXPIRED_KEY_SIGNATURE (signed with expired key after key.expires or without publish time)
 *   - INTEGRITY_MISMATCH (lockfile integrity missing or != registry dist.integrity)
 *   - PROVENANCE_REGRESSION (upgrading pkg from a replaced baseVersion -> headVersion dropped SLSA provenance)
 */
export async function checkProvenanceGate(
  addedPackages,
  {
    headLockfileSources = null,
    headLockfilePackages = null,
    baseLockfilePackages = null,
    concurrency = DEFAULT_CONCURRENCY,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
    nowMs = Date.now(),
    fetchFn = globalThis.fetch,
    registryBaseUrl = 'https://registry.npmjs.org',
    keysUrl = 'https://registry.npmjs.org/-/npm/v1/keys',
    mode = 'observe',
  } = {},
) {
  const findings = [];
  const networkWarnings = [];
  if (!addedPackages || addedPackages.length === 0) {
    return {
      findings,
      networkWarnings,
      checkedCount: 0,
      verifiedCount: 0,
      slsaAttestedCount: 0,
      slsaCoveragePct: null,
    };
  }

  const networkSeverity = mode === 'enforce' ? 'error' : 'warning';

  let keys;
  try {
    keys = await loadNpmRegistryKeys({
      keysUrl,
      fetchFn,
      timeoutMs,
      maxRetries,
      retryDelayMs,
      nowMs,
    });
  } catch (err) {
    const reason = String(err?.message || err || 'keys_fetch_failed');
    networkWarnings.push({ check: 'provenance_gate', package: null, version: null, reason });
    findings.push({
      check: 'provenance_gate',
      code: 'provenance_network_error',
      severity: networkSeverity,
      detail: `Failed to fetch official npm registry signing keys: ${sanitizeText(reason)}`,
    });
    return {
      findings,
      networkWarnings,
      checkedCount: addedPackages.length,
      verifiedCount: 0,
      slsaAttestedCount: 0,
      slsaCoveragePct: 0,
    };
  }

  // Index head package IDs so we ONLY compare against *replaced* base versions (not co-installed majors)
  const headIds = new Set();
  if (headLockfilePackages instanceof Map) {
    for (const id of headLockfilePackages.keys()) headIds.add(id);
  } else if (Array.isArray(headLockfilePackages)) {
    for (const e of headLockfilePackages) {
      if (e?.name && e?.version) headIds.add(`${e.name}@${e.version}`);
    }
  } else {
    for (const e of addedPackages) {
      if (e?.name && e?.version) headIds.add(`${e.name}@${e.version}`);
    }
  }

  // Index replaced base versions by package name
  const replacedBaseVersionsByName = new Map();
  const baseEntries =
    baseLockfilePackages instanceof Map
      ? [...baseLockfilePackages.values()]
      : Array.isArray(baseLockfilePackages)
        ? baseLockfilePackages
        : [];
  for (const entry of baseEntries) {
    if (!entry?.name || !entry?.version) continue;
    const baseId = `${entry.name}@${entry.version}`;
    // Skip base versions that remain co-installed in head (avoid false regression across co-installed majors)
    if (headIds.has(baseId)) continue;
    if (!replacedBaseVersionsByName.has(entry.name)) replacedBaseVersionsByName.set(entry.name, new Set());
    replacedBaseVersionsByName.get(entry.name).add(entry.version);
  }

  // Collect all (name, version) pairs to fetch: added head versions + replaced base versions
  const fetchPairs = new Map();
  for (const entry of addedPackages) {
    const id = `${entry.name}@${entry.version}`;
    fetchPairs.set(id, { name: entry.name, version: entry.version });
    const replacedVers = replacedBaseVersionsByName.get(entry.name);
    if (replacedVers) {
      for (const bv of replacedVers) {
        if (bv !== entry.version) {
          fetchPairs.set(`${entry.name}@${bv}`, { name: entry.name, version: bv });
        }
      }
    }
  }

  const baseUrl = registryBaseUrl.replace(/\/+$/, '');
  const pairList = [...fetchPairs.values()];
  const distResults = new Map();

  await runWithConcurrency(pairList, concurrency, async ({ name, version }) => {
    const id = `${name}@${version}`;
    const url = `${baseUrl}/${encodeNpmPackagePath(name)}/${encodeURIComponent(version)}`;
    const fetched = await fetchWithRetry(
      fetchFn,
      url,
      { method: 'GET', headers: { accept: 'application/json' } },
      { timeoutMs, maxRetries, retryDelayMs },
    );
    if (!fetched.ok) {
      distResults.set(id, { ok: false, status: 0, reason: fetched.reason });
      return;
    }
    if (!fetched.res.ok) {
      distResults.set(id, { ok: false, status: fetched.res.status, reason: `HTTP ${fetched.res.status}` });
      return;
    }
    try {
      const data = await fetched.res.json();
      const dist = isPlainObject(data?.dist) ? data.dist : {};
      distResults.set(id, { ok: true, status: fetched.res.status, dist });
    } catch (err) {
      distResults.set(id, { ok: false, status: fetched.res.status, reason: `json_parse_error:${err.message}` });
    }
  });

  // For any head package signed exclusively by expired keys, fetch packument `time` map so historical vs post-expiry is exact
  const keyMap = new Map(keys.map((k) => [k.keyid, k]));
  const pkgsNeedingTime = new Set();
  for (const entry of addedPackages) {
    const id = `${entry.name}@${entry.version}`;
    const headLookup = distResults.get(id);
    if (!headLookup || !headLookup.ok) continue;
    const sigs = Array.isArray(headLookup.dist?.signatures) ? headLookup.dist.signatures : [];
    let hasActive = false;
    let hasExpired = false;
    for (const s of sigs) {
      const k = keyMap.get(s?.keyid);
      if (!k) continue;
      const expMs = k.expires ? Date.parse(k.expires) : Number.NaN;
      if (k.expires && !Number.isNaN(expMs) && expMs <= nowMs) hasExpired = true;
      else hasActive = true;
    }
    if (hasExpired && !hasActive) {
      pkgsNeedingTime.add(entry.name);
    }
  }

  const packumentTimesByPkg = new Map();
  if (pkgsNeedingTime.size > 0) {
    await runWithConcurrency([...pkgsNeedingTime], concurrency, async (pkgName) => {
      const url = `${baseUrl}/${encodeNpmPackagePath(pkgName)}`;
      const fetched = await fetchWithRetry(
        fetchFn,
        url,
        { method: 'GET', headers: { accept: 'application/json' } },
        { timeoutMs, maxRetries, retryDelayMs },
      );
      if (!fetched.ok || !fetched.res.ok) return;
      try {
        const data = await fetched.res.json();
        if (isPlainObject(data?.time)) {
          packumentTimesByPkg.set(pkgName, data.time);
        }
      } catch {
        // Leave missing -> expired key fails closed with expired_key_missing_publish_time
      }
    });
  }

  let verifiedCount = 0;
  let slsaAttestedCount = 0;
  const reportedBaseErrors = new Set();

  for (const entry of addedPackages) {
    const id = `${entry.name}@${entry.version}`;
    const headLookup = distResults.get(id);
    if (!headLookup || !headLookup.ok) {
      const reason = headLookup ? headLookup.reason : 'missing_lookup';
      networkWarnings.push({ check: 'provenance_gate', package: entry.name, version: entry.version, reason });
      findings.push({
        check: 'provenance_gate',
        code: 'provenance_network_error',
        severity: networkSeverity,
        package: entry.name,
        version: entry.version,
        detail: `Failed to fetch npm provenance metadata for "${sanitizeText(id)}": ${sanitizeText(reason)}`,
      });
      continue;
    }

    const sourceRec = headLockfileSources instanceof Map ? headLockfileSources.get(id) : null;
    const lockIntegrities =
      sourceRec && sourceRec.integritySet && sourceRec.integritySet.size > 0
        ? [...sourceRec.integritySet]
        : typeof entry.integrity === 'string' && entry.integrity.trim()
          ? [entry.integrity.trim()]
          : [null];

    const publishedAtIso =
      typeof entry.publishedAt === 'string' && entry.publishedAt.trim()
        ? entry.publishedAt.trim()
        : typeof packumentTimesByPkg.get(entry.name)?.[entry.version] === 'string'
          ? packumentTimesByPkg.get(entry.name)[entry.version]
          : null;

    let pkgVerified = false;
    let pkgSlsa = false;
    let reportedSigIssue = false;

    for (const lockInt of lockIntegrities) {
      const prov = verifyPackageProvenance({
        name: entry.name,
        version: entry.version,
        lockfileIntegrity: lockInt,
        registryDist: headLookup.dist,
        keys,
        nowMs,
        publishedAtIso,
      });

      if (!prov.integrity_match) {
        findings.push({
          check: 'provenance_gate',
          code: 'INTEGRITY_MISMATCH',
          severity: 'error',
          package: entry.name,
          version: entry.version,
          lockfileIntegrity: lockInt,
          registryIntegrity: prov.registry_integrity,
          detail: lockInt
            ? `Integrity mismatch for "${sanitizeText(id)}": lockfile hash does not match npm registry dist.integrity`
            : `Missing lockfile or registry integrity hash for "${sanitizeText(id)}"`,
        });
      }

      if (prov.signature_status === 'verified') {
        pkgVerified = true;
      } else if (!reportedSigIssue) {
        reportedSigIssue = true;
        if (prov.signature_status === 'missing') {
          findings.push({
            check: 'provenance_gate',
            code: 'MISSING_NPM_SIGNATURE',
            severity: 'error',
            package: entry.name,
            version: entry.version,
            detail: `Missing npm registry ECDSA signature (dist.signatures empty/absent) for "${sanitizeText(id)}"`,
          });
        } else if (
          new Set(['expired_key_post_expiry', 'expired_key_missing_publish_time']).has(prov.signature_reason)
        ) {
          findings.push({
            check: 'provenance_gate',
            code: 'EXPIRED_KEY_SIGNATURE',
            severity: 'error',
            package: entry.name,
            version: entry.version,
            keyid: prov.signature_keyid,
            reason: prov.signature_reason,
            detail: `Expired npm signing key rejected for "${sanitizeText(id)}" (${sanitizeText(prov.signature_reason)})`,
          });
        } else {
          findings.push({
            check: 'provenance_gate',
            code: 'INVALID_NPM_SIGNATURE',
            severity: 'error',
            package: entry.name,
            version: entry.version,
            keyid: prov.signature_keyid,
            reason: prov.signature_reason,
            detail: `Cryptographic npm ECDSA signature verification failed for "${sanitizeText(id)}" (${sanitizeText(prov.signature_reason || prov.signature_status)})`,
          });
        }
      }

      if (prov.slsa_provenance) {
        pkgSlsa = true;
      }
    }

    if (pkgVerified) verifiedCount += 1;
    if (pkgSlsa) slsaAttestedCount += 1;

    // SLSA provenance regression check against REPLACED base versions only (fail-closed on non-404 base lookup error)
    const replacedVers = replacedBaseVersionsByName.get(entry.name);
    if (replacedVers) {
      for (const bv of [...replacedVers].sort()) {
        if (bv === entry.version) continue;
        const baseId = `${entry.name}@${bv}`;
        const baseLookup = distResults.get(baseId);
        if (!baseLookup || !baseLookup.ok) {
          // Clean HTTP 404 (unpublished/removed base version) is allowed; all other failures fail closed
          if (baseLookup && baseLookup.status === 404) continue;
          if (!reportedBaseErrors.has(baseId)) {
            reportedBaseErrors.add(baseId);
            const reason = baseLookup ? baseLookup.reason : 'missing_base_lookup';
            networkWarnings.push({ check: 'provenance_gate', package: entry.name, version: bv, reason });
            findings.push({
              check: 'provenance_gate',
              code: 'provenance_network_error',
              severity: networkSeverity,
              package: entry.name,
              version: bv,
              detail: `Failed to fetch replaced base version "${sanitizeText(baseId)}" for SLSA provenance regression check: ${sanitizeText(reason)}`,
            });
          }
          continue;
        }
        const reg = detectProvenanceRegression(baseLookup.dist, headLookup.dist);
        if (reg.regressed) {
          findings.push({
            check: 'provenance_gate',
            code: 'PROVENANCE_REGRESSION',
            severity: 'error',
            package: entry.name,
            baseVersion: bv,
            version: entry.version,
            basePredicateType: reg.basePredicateType,
            detail: `SLSA provenance regression for "${sanitizeText(entry.name)}" (${sanitizeText(bv)} -> ${sanitizeText(entry.version)}): base had "${sanitizeText(reg.basePredicateType)}" but head dropped provenance`,
          });
        }
      }
    }
  }

  const slsaCoveragePct =
    addedPackages.length > 0 ? Number(((slsaAttestedCount / addedPackages.length) * 100).toFixed(1)) : null;

  return {
    findings,
    networkWarnings,
    checkedCount: addedPackages.length,
    verifiedCount,
    slsaAttestedCount,
    slsaCoveragePct,
  };
}

/**
 * Parse a direct dependency spec for Fleet BOM alignment:
 *   - Supports exact (`4.6.7`, `=4.6.7`), caret (`^4.6.7`), and tilde (`~4.6.7`) pinned semvers
 *   - Preserves prerelease tags (`^4.6.7-rc.1` -> `4.6.7-rc.1`, NEVER stripped to `4.6.7`)
 *   - Rejects upper-bound/complex ranges (`<=4.6.7`, `<4.6.7`, `>=1.0.0 <4.6.7`, `||`, `*`) as non-aligned
 *   - Handles `npm:` aliases (`npm:pkg@^6.0.2`), returning `{ version, aliasTarget, nonExactRange }`
 */
function parseBomSpec(spec) {
  let s = String(spec || '').trim();
  if (!s || isNonRegistryRefString(s)) {
    return { version: null, aliasTarget: null, nonExactRange: false };
  }
  let aliasTarget = null;
  if (s.startsWith('npm:')) {
    const body = s.slice(4).trim();
    const atIdx = body.startsWith('@') ? body.indexOf('@', 1) : body.indexOf('@');
    if (atIdx <= 0) {
      return { version: null, aliasTarget: body || null, nonExactRange: true };
    }
    aliasTarget = body.slice(0, atIdx).trim();
    s = body.slice(atIdx + 1).trim();
  }
  // Only allow optional exact/caret/tilde prefix followed by strict semver (preserving prerelease)
  const m = /^(?:\^|~|=)?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?$/.exec(s);
  if (m) {
    return { version: m[1], aliasTarget, nonExactRange: false };
  }
  return { version: null, aliasTarget, nonExactRange: true };
}

const BOM_TOOLCHAIN_KEYS = Object.freeze(new Set(['node', 'pnpm']));

export function loadFleetBom(bomFile) {
  if (!bomFile) return { loaded: false, missing: false, empty: false, golden: null, error: null };
  if (!fs.existsSync(bomFile)) return { loaded: false, missing: true, empty: false, golden: null, error: null };
  try {
    const raw = JSON.parse(fs.readFileSync(bomFile, 'utf8'));
    if (!isPlainObject(raw)) {
      return { loaded: false, missing: false, empty: false, golden: null, error: 'bom_file_not_object' };
    }
    const pkgsMeta = isPlainObject(raw.packages) ? raw.packages : null;
    const isToolchainKey = (pkg) => {
      if (pkgsMeta && isPlainObject(pkgsMeta[pkg])) {
        if (pkgsMeta[pkg].kind === 'toolchain') return true;
        if (pkgsMeta[pkg].kind === 'npm') return false;
      }
      return BOM_TOOLCHAIN_KEYS.has(pkg);
    };

    const golden = new Map();
    if (isPlainObject(raw.golden)) {
      for (const [pkg, ver] of Object.entries(raw.golden)) {
        if (isToolchainKey(pkg)) continue;
        if (typeof ver === 'string' && ver.trim()) golden.set(pkg, ver.trim());
      }
    } else if (pkgsMeta) {
      for (const [pkg, info] of Object.entries(pkgsMeta)) {
        if (isToolchainKey(pkg)) continue;
        if (isPlainObject(info) && typeof info.golden === 'string' && info.golden.trim()) {
          golden.set(pkg, info.golden.trim());
        }
      }
    }
    return { loaded: true, missing: false, empty: golden.size === 0, golden, error: null };
  } catch (err) {
    return { loaded: false, missing: false, empty: false, golden: null, error: `bom_file_read_error:${err.message}` };
  }
}

/**
 * Check #8: Optional Fleet BOM Alignment Check.
 * Compares newly added or changed direct dependencies in package.json manifests against
 * canonical `fleet-bom.json` golden versions (excluding toolchain pins). Advisory warning unless `enforceBom: true`.
 */
export function checkBomAlignment(baseManifests, headManifests, goldenMap, { enforceBom = false } = {}) {
  const findings = [];
  let checkedCount = 0;
  if (!headManifests || !(goldenMap instanceof Map) || goldenMap.size === 0) {
    return { findings, checkedCount, driftCount: 0 };
  }

  const sections = ['dependencies', 'devDependencies'];
  const severity = enforceBom ? 'error' : 'warning';

  for (const [file, headPj] of headManifests.entries()) {
    const basePj = baseManifests ? baseManifests.get(file) : null;
    for (const section of sections) {
      const headBlk = headPj[section];
      if (!isPlainObject(headBlk)) continue;
      const baseBlk = basePj && isPlainObject(basePj[section]) ? basePj[section] : null;
      for (const [pkg, rawSpec] of Object.entries(headBlk)) {
        const headSpec = String(rawSpec ?? '').trim();
        const parsed = parseBomSpec(headSpec);
        const aliasTarget = parsed.aliasTarget;

        // Check aliasTarget BEFORE pkg so `"react": "npm:@evil/react@19.3.1"` is NEVER treated as aligned to `react`
        let bomPkg = null;
        let aliasMismatch = false;
        if (aliasTarget) {
          if (goldenMap.has(aliasTarget)) {
            bomPkg = aliasTarget;
          } else if (goldenMap.has(pkg)) {
            bomPkg = pkg;
            aliasMismatch = aliasTarget !== pkg;
          }
        } else if (goldenMap.has(pkg)) {
          bomPkg = pkg;
        }
        if (!bomPkg) continue;

        const baseSpec =
          baseBlk && Object.prototype.hasOwnProperty.call(baseBlk, pkg) ? String(baseBlk[pkg] ?? '').trim() : null;
        if (baseSpec === headSpec) continue; // unchanged direct dependency

        checkedCount += 1;
        const goldenVer = goldenMap.get(bomPkg);

        if (aliasMismatch) {
          findings.push({
            check: 'bom_alignment',
            code: 'bom_version_drift',
            severity,
            file,
            section,
            package: bomPkg,
            spec: headSpec,
            current: `${aliasTarget}@${parsed.version || headSpec}`,
            golden: goldenVer,
            detail: `Direct dependency "${sanitizeText(pkg)}" aliases to "${sanitizeText(aliasTarget)}" (${sanitizeText(headSpec)}) instead of canonical Fleet BOM package "${sanitizeText(bomPkg)}@${sanitizeText(goldenVer)}" in ${sanitizeText(file)} (${section})`,
          });
          continue;
        }

        if (parsed.nonExactRange) {
          findings.push({
            check: 'bom_alignment',
            code: 'bom_version_drift',
            severity,
            file,
            section,
            package: bomPkg,
            spec: headSpec,
            current: headSpec,
            golden: goldenVer,
            detail: `Direct dependency "${sanitizeText(pkg)}" (${sanitizeText(headSpec)}) uses non-exact range instead of Fleet BOM golden version ${sanitizeText(goldenVer)} in ${sanitizeText(file)} (${section})`,
          });
          continue;
        }

        if (!parsed.version || parsed.version === goldenVer) continue;

        findings.push({
          check: 'bom_alignment',
          code: 'bom_version_drift',
          severity,
          file,
          section,
          package: bomPkg,
          spec: headSpec,
          current: parsed.version,
          golden: goldenVer,
          detail: `Direct dependency "${sanitizeText(pkg)}" (${sanitizeText(headSpec)} -> ${sanitizeText(parsed.version)}) drifts from Fleet BOM golden version ${sanitizeText(goldenVer)} in ${sanitizeText(file)} (${section})`,
        });
      }
    }
  }

  findings.sort(
    (a, b) =>
      String(a.file || '').localeCompare(String(b.file || '')) ||
      String(a.package || '').localeCompare(String(b.package || '')),
  );
  return { findings, checkedCount, driftCount: findings.length };
}

function parseCsvList(value) {
  if (value === undefined || value === null || value === '') return [];
  return String(value)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function parseCliArgs(argv) {
  const opts = {
    base: 'origin/main',
    head: 'WORKTREE',
    cwd: process.cwd(),
    repo: '',
    budgetFile: '',
    maxDirect: null,
    maxLockfile: null,
    retired: [...DEFAULT_RETIRED_PACKAGES],
    allowRetired: [],
    firstPartyPkg: '',
    firstPartyRepo: '',
    minAgeHours: DEFAULT_MIN_AGE_HOURS,
    mode: 'observe',
    skipNetwork: false,
    bom: '',
    enforceBom: false,
    json: false,
    help: false,
  };

  const requireValue = (flag, idx) => {
    if (idx + 1 >= argv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    return argv[idx + 1];
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--base') {
      opts.base = requireValue(arg, i);
      i += 1;
    } else if (arg === '--head') {
      opts.head = requireValue(arg, i);
      i += 1;
    } else if (arg === '--cwd') {
      opts.cwd = requireValue(arg, i);
      i += 1;
    } else if (arg === '--repo') {
      opts.repo = requireValue(arg, i);
      i += 1;
    } else if (arg === '--budget-file') {
      opts.budgetFile = requireValue(arg, i);
      i += 1;
    } else if (arg === '--max-direct') {
      const rawVal = requireValue(arg, i).trim();
      if (!/^\d+$/.test(rawVal)) throw new Error(`Invalid --max-direct: ${argv[i + 1]}`);
      opts.maxDirect = Number.parseInt(rawVal, 10);
      i += 1;
    } else if (arg === '--max-lockfile') {
      const rawVal = requireValue(arg, i).trim();
      if (!/^\d+$/.test(rawVal)) throw new Error(`Invalid --max-lockfile: ${argv[i + 1]}`);
      opts.maxLockfile = Number.parseInt(rawVal, 10);
      i += 1;
    } else if (arg === '--retired') {
      opts.retired = parseCsvList(requireValue(arg, i));
      i += 1;
    } else if (arg === '--allow-retired') {
      opts.allowRetired = parseCsvList(requireValue(arg, i));
      i += 1;
    } else if (arg === '--first-party-pkg') {
      opts.firstPartyPkg = requireValue(arg, i).trim();
      i += 1;
    } else if (arg === '--first-party-repo') {
      opts.firstPartyRepo = requireValue(arg, i).trim();
      i += 1;
    } else if (arg === '--min-age-hours') {
      const rawVal = requireValue(arg, i).trim();
      const val = Number(rawVal);
      if (!rawVal || !Number.isFinite(val) || val < 0) throw new Error(`Invalid --min-age-hours: ${argv[i + 1]}`);
      opts.minAgeHours = val;
      i += 1;
    } else if (arg === '--mode') {
      const val = requireValue(arg, i);
      if (val !== 'observe' && val !== 'enforce') {
        throw new Error(`Invalid --mode "${val}" (expected "observe" or "enforce")`);
      }
      opts.mode = val;
      i += 1;
    } else if (arg === '--skip-network') {
      opts.skipNetwork = true;
    } else if (arg === '--bom') {
      opts.bom = requireValue(arg, i);
      i += 1;
    } else if (arg === '--enforce-bom') {
      opts.enforceBom = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return opts;
}

export async function runAdmissionGate(options = {}, deps = {}) {
  const opts = {
    base: 'origin/main',
    head: 'WORKTREE',
    cwd: process.cwd(),
    repo: '',
    budgetFile: '',
    maxDirect: null,
    maxLockfile: null,
    retired: [...DEFAULT_RETIRED_PACKAGES],
    allowRetired: [],
    firstPartyPkg: '',
    firstPartyRepo: '',
    minAgeHours: DEFAULT_MIN_AGE_HOURS,
    mode: 'observe',
    skipNetwork: false,
    bom: '',
    enforceBom: false,
    ...options,
  };

  const fetchFn = deps.fetchFn || globalThis.fetch;
  const nowMs = deps.nowMs ?? Date.now();
  const concurrency = deps.concurrency ?? DEFAULT_CONCURRENCY;
  const timeoutMs = deps.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxRetries = deps.maxRetries ?? DEFAULT_MAX_RETRIES;
  const retryDelayMs = deps.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS;

  const findings = [];
  const networkWarnings = [];
  const resolvedCwd = path.resolve(opts.cwd);
  const explicitRepo = Boolean(opts.repo && String(opts.repo).trim());
  const repoLabel = explicitRepo ? String(opts.repo).trim() : path.basename(resolvedCwd);

  const headSnap = createRepoSnapshot(resolvedCwd, opts.head);
  if (!headSnap.ok) {
    findings.push({
      check: 'git_head',
      code: 'head_ref_unavailable',
      severity: 'error',
      detail: `Failed to read head snapshot (${sanitizeText(opts.head)}): ${sanitizeText(headSnap.error)}`,
    });
  }

  const baseSnap = createRepoSnapshot(resolvedCwd, opts.base);
  if (!baseSnap.ok) {
    findings.push({
      check: 'git_base',
      code: 'base_ref_unavailable',
      severity: 'error',
      detail: `Failed to read base snapshot (${sanitizeText(opts.base)}): ${sanitizeText(baseSnap.error)}`,
    });
  }

  const firstParty = opts.firstParty || buildFirstPartyConfig(opts.firstPartyPkg, opts.firstPartyRepo);
  const headMetrics = headSnap.ok ? scanSnapshotMetrics(headSnap, { firstParty }) : null;
  const baseMetrics = baseSnap.ok ? scanSnapshotMetrics(baseSnap, { firstParty }) : null;

  if (headMetrics && headMetrics.parseErrors.length > 0) {
    for (const err of headMetrics.parseErrors) {
      findings.push({
        check: 'manifest_parse',
        code: 'head_parse_error',
        severity: 'error',
        detail: `Failed parsing head file: ${sanitizeText(err)}`,
      });
    }
  }

  // Check 1: Dependency budget ceiling
  const budgetLookup = loadBudgetCeilings(opts.budgetFile, repoLabel, { explicitRepo });
  if (budgetLookup.error) {
    findings.push({
      check: 'budget',
      code: 'budget_file_error',
      severity: 'error',
      detail: `Failed loading budget file "${sanitizeText(opts.budgetFile)}": ${sanitizeText(budgetLookup.error)}`,
    });
  } else if (budgetLookup.repoNotFound && (opts.maxDirect === null || opts.maxLockfile === null)) {
    findings.push({
      check: 'budget',
      code: 'budget_repo_not_found',
      severity: 'error',
      detail: `Repository "${sanitizeText(repoLabel)}" not found in budget file "${sanitizeText(opts.budgetFile)}"`,
    });
  }

  const ceilingDirect = opts.maxDirect !== null ? opts.maxDirect : budgetLookup.ceilingDirect;
  const ceilingLockfile = opts.maxLockfile !== null ? opts.maxLockfile : budgetLookup.ceilingLockfile;

  if (headMetrics) {
    if (ceilingDirect !== null && headMetrics.directDeps > ceilingDirect) {
      findings.push({
        check: 'budget',
        code: 'direct_budget_exceeded',
        severity: 'error',
        actual: headMetrics.directDeps,
        ceiling: ceilingDirect,
        detail: `Direct dependencies (${headMetrics.directDeps}) exceed ceiling (${ceilingDirect}) by +${headMetrics.directDeps - ceilingDirect}`,
      });
    }
    if (ceilingLockfile !== null && headMetrics.lockfileEntries > ceilingLockfile) {
      findings.push({
        check: 'budget',
        code: 'lockfile_budget_exceeded',
        severity: 'error',
        actual: headMetrics.lockfileEntries,
        ceiling: ceilingLockfile,
        detail: `Lockfile entries (${headMetrics.lockfileEntries}) exceed ceiling (${ceilingLockfile}) by +${headMetrics.lockfileEntries - ceilingLockfile}`,
      });
    }
  }

  // Check 2: Lockfile integrity
  if (baseMetrics && headMetrics) {
    findings.push(...checkLockfileIntegrity(baseMetrics, headMetrics));
  }

  // Check 3: Zero new install scripts & forbidden build-script bypasses
  if (baseMetrics && headMetrics) {
    findings.push(...checkNewInstallScripts(baseMetrics, headMetrics));
  }

  // Check 4: Zero retired packages
  if (headMetrics) {
    const retiredFindings = checkRetiredPackages(
      headMetrics.packageJsonManifests,
      baseMetrics ? baseMetrics.packageJsonManifests : null,
      new Set(opts.retired),
      new Set(opts.allowRetired),
    );
    findings.push(...retiredFindings);
  }

  const addedPackages =
    baseMetrics && headMetrics
      ? diffAddedLockfilePackages(
          baseMetrics.lockfilePackages,
          headMetrics.lockfilePackages,
          baseMetrics.allLockfileSources,
          headMetrics.allLockfileSources,
        )
      : [];

  // Check 5, 6 & 7: Soak gate + OSV vulnerability gate + Cryptographic ECDSA/SLSA Provenance gate
  let soakChecked = 0;
  let osvChecked = 0;
  let provenanceChecked = 0;
  let provenanceVerified = 0;
  let provenanceSlsaAttested = 0;
  let provenanceSlsaPct = null;
  if (!opts.skipNetwork && baseMetrics && headMetrics && addedPackages.length > 0) {
    const [soakRes, osvRes, provRes] = await Promise.all([
      checkSoakGate(addedPackages, {
        minAgeHours: opts.minAgeHours,
        concurrency,
        timeoutMs,
        maxRetries,
        retryDelayMs,
        nowMs,
        fetchFn,
        mode: opts.mode,
      }),
      checkOsvGate(addedPackages, {
        timeoutMs,
        maxRetries,
        retryDelayMs,
        fetchFn,
        mode: opts.mode,
      }),
      checkProvenanceGate(addedPackages, {
        headLockfileSources: headMetrics.allLockfileSources,
        headLockfilePackages: headMetrics.lockfilePackages,
        baseLockfilePackages: baseMetrics.lockfilePackages,
        concurrency,
        timeoutMs,
        maxRetries,
        retryDelayMs,
        nowMs,
        fetchFn,
        mode: opts.mode,
      }),
    ]);
    soakChecked = soakRes.checkedCount;
    osvChecked = osvRes.checkedCount;
    provenanceChecked = provRes.checkedCount;
    provenanceVerified = provRes.verifiedCount;
    provenanceSlsaAttested = provRes.slsaAttestedCount;
    provenanceSlsaPct = provRes.slsaCoveragePct;
    findings.push(...soakRes.findings, ...osvRes.findings, ...provRes.findings);
    networkWarnings.push(...soakRes.networkWarnings, ...osvRes.networkWarnings, ...provRes.networkWarnings);
  }

  // Check 8: Optional Fleet BOM Alignment Check (fail-closed when --enforce-bom is set)
  const bomLookup = loadFleetBom(opts.bom);
  let bomChecked = 0;
  let bomDrift = 0;
  let bomActive = false;
  if (bomLookup.error) {
    bomActive = true;
    findings.push({
      check: 'bom_alignment',
      code: 'bom_file_error',
      severity: opts.enforceBom ? 'error' : 'warning',
      detail: `Failed loading Fleet BOM file "${sanitizeText(opts.bom)}": ${sanitizeText(bomLookup.error)}`,
    });
  } else if (opts.enforceBom && (!opts.bom || bomLookup.missing)) {
    bomActive = true;
    findings.push({
      check: 'bom_alignment',
      code: 'bom_file_missing',
      severity: 'error',
      detail: opts.bom
        ? `Required Fleet BOM file "${sanitizeText(opts.bom)}" not found (--enforce-bom fail-closed)`
        : 'Flag --enforce-bom requires --bom <path> to be specified (fail-closed)',
    });
  } else if (bomLookup.loaded && bomLookup.empty) {
    bomActive = true;
    findings.push({
      check: 'bom_alignment',
      code: 'bom_file_empty',
      severity: opts.enforceBom ? 'error' : 'warning',
      detail: `Fleet BOM file "${sanitizeText(opts.bom)}" contains 0 npm golden entries`,
    });
  } else if (bomLookup.loaded && baseMetrics && headMetrics) {
    bomActive = true;
    const bomRes = checkBomAlignment(
      baseMetrics.packageJsonManifests,
      headMetrics.packageJsonManifests,
      bomLookup.golden,
      { enforceBom: opts.enforceBom },
    );
    bomChecked = bomRes.checkedCount;
    bomDrift = bomRes.driftCount;
    findings.push(...bomRes.findings);
  }

  const errorFindings = findings.filter((f) => f.severity === 'error');
  const warningFindings = findings.filter((f) => f.severity === 'warning');
  const blocked = opts.mode === 'enforce' && (errorFindings.length > 0 || networkWarnings.length > 0);
  const exitCode = blocked ? 1 : 0;

  const checkStatus = (checkName, skipped = false) => {
    if (skipped) return 'SKIPPED';
    const matching = findings.filter((f) => f.check === checkName);
    if (matching.some((f) => f.severity === 'error')) return 'FAIL';
    if (matching.length > 0) return 'WARN';
    return 'PASS';
  };

  const diffSkipped = !(baseMetrics && headMetrics);
  const networkSkipped = opts.skipNetwork || diffSkipped;

  const checks = {
    budget: {
      status: checkStatus('budget', !headMetrics),
      direct: headMetrics ? headMetrics.directDeps : 0,
      ceilingDirect,
      lockfile: headMetrics ? headMetrics.lockfileEntries : 0,
      ceilingLockfile,
    },
    lockfile_integrity: {
      status: checkStatus('lockfile_integrity', diffSkipped),
    },
    install_scripts: {
      status: checkStatus('install_scripts', diffSkipped),
    },
    retired_packages: {
      status: checkStatus('retired_packages', !headMetrics),
      activeRetired: [...new Set(opts.retired)].filter((p) => !new Set(opts.allowRetired).has(p)),
    },
    soak_gate: {
      status: checkStatus('soak_gate', networkSkipped),
      minAgeHours: opts.minAgeHours,
      checkedPackages: soakChecked,
    },
    osv_gate: {
      status: checkStatus('osv_gate', networkSkipped),
      checkedPackages: osvChecked,
    },
    provenance_gate: {
      status: checkStatus('provenance_gate', networkSkipped),
      checkedPackages: provenanceChecked,
      verifiedPackages: provenanceVerified,
      slsaAttested: provenanceSlsaAttested,
      slsaCoveragePct: provenanceSlsaPct,
    },
    bom_alignment: {
      status: checkStatus('bom_alignment', !bomActive || (diffSkipped && !bomLookup.error && !(opts.enforceBom && (!opts.bom || bomLookup.missing || bomLookup.empty)))),
      bomFile: opts.bom || null,
      enforceBom: Boolean(opts.enforceBom),
      checkedCount: bomChecked,
      driftCount: bomDrift,
    },
  };

  return {
    repo: repoLabel,
    cwd: resolvedCwd,
    base: opts.base,
    head: opts.head,
    mode: opts.mode,
    skipNetwork: opts.skipNetwork,
    addedPackagesCount: addedPackages.length,
    addedPackages,
    checks,
    findings,
    findingsCount: findings.length,
    errorCount: errorFindings.length,
    warningCount: warningFindings.length,
    network_warnings: networkWarnings,
    blocked,
    exitCode,
  };
}

function escapeMdCell(value) {
  return sanitizeText(value).replace(/\|/g, '\\|');
}

export function formatMarkdownSummary(report) {
  const lines = [
    `## Dependency Admission Gate (\`${escapeMdCell(report.mode)}\`)`,
    '',
    `- **Repo:** \`${escapeMdCell(report.repo)}\` | **Range:** \`${escapeMdCell(report.base)}\` -> \`${escapeMdCell(report.head)}\``,
    `- **Direct deps:** ${report.checks.budget.direct}${report.checks.budget.ceilingDirect !== null ? ` / ${report.checks.budget.ceilingDirect}` : ' (unbounded)'} | **Lockfile entries:** ${report.checks.budget.lockfile}${report.checks.budget.ceilingLockfile !== null ? ` / ${report.checks.budget.ceilingLockfile}` : ' (unbounded)'}`,
    `- **Added/changed lockfile packages:** ${report.addedPackagesCount} | **Findings:** ${report.findingsCount} (${report.errorCount} error, ${report.warningCount} warning) | **Network warnings:** ${report.network_warnings.length}`,
    '',
    '| Check | Status | Details |',
    '|---|---|---|',
    `| Budget Ceiling | \`${report.checks.budget.status}\` | direct=${report.checks.budget.direct}${report.checks.budget.ceilingDirect !== null ? `/${report.checks.budget.ceilingDirect}` : ''}, lockfile=${report.checks.budget.lockfile}${report.checks.budget.ceilingLockfile !== null ? `/${report.checks.budget.ceilingLockfile}` : ''} |`,
    `| Lockfile Integrity | \`${report.checks.lockfile_integrity.status}\` | verified npmjs tarball paths, strict YAML/snapshots allowlist, integrity, symlinks |`,
    `| Install Scripts | \`${report.checks.install_scripts.status}\` | zero new \`hasInstallScript\` / \`onlyBuiltDependencies\` / \`configDependencies\` / bypasses |`,
    `| Retired Packages | \`${report.checks.retired_packages.status}\` | active set: ${report.checks.retired_packages.activeRetired.length} package(s) |`,
    `| Soak Gate (${report.checks.soak_gate.minAgeHours}h) | \`${report.checks.soak_gate.status}\` | checked=${report.checks.soak_gate.checkedPackages}${report.skipNetwork ? ' (--skip-network)' : ''} |`,
    `| OSV Vulnerabilities | \`${report.checks.osv_gate.status}\` | checked=${report.checks.osv_gate.checkedPackages}${report.skipNetwork ? ' (--skip-network)' : ''} |`,
  ];

  if (report.checks.provenance_gate) {
    const pg = report.checks.provenance_gate;
    const slsaStr =
      pg.slsaCoveragePct !== null && pg.slsaCoveragePct !== undefined
        ? `, SLSA=${pg.slsaAttested}/${pg.checkedPackages} (${pg.slsaCoveragePct}%)`
        : '';
    lines.push(
      `| Provenance & ECDSA | \`${pg.status}\` | checked=${pg.checkedPackages}, verified=${pg.verifiedPackages}${slsaStr}${report.skipNetwork ? ' (--skip-network)' : ''} |`,
    );
  }
  if (report.checks.bom_alignment) {
    const bom = report.checks.bom_alignment;
    const bomDetails =
      bom.status === 'SKIPPED'
        ? 'not configured'
        : `checked=${bom.checkedCount}, drift=${bom.driftCount}${bom.enforceBom ? ' (enforced)' : ' (advisory)'}`;
    lines.push(`| Fleet BOM Alignment | \`${bom.status}\` | ${bomDetails} |`);
  }
  lines.push('');

  if (report.findings.length > 0) {
    lines.push('### Findings', '', '| Severity | Check | Code | Detail |', '|---|---|---|---|');
    for (const f of report.findings) {
      lines.push(
        `| \`${escapeMdCell(f.severity)}\` | \`${escapeMdCell(f.check)}\` | \`${escapeMdCell(f.code)}\` | ${escapeMdCell(f.detail)} |`,
      );
    }
    lines.push('');
  }

  if (report.network_warnings.length > 0) {
    lines.push(
      `> **Network warnings:** ${report.network_warnings.length} lookup issue(s) (${report.mode === 'enforce' ? 'blocking in enforce mode' : 'non-blocking in observe mode'}).`,
      '',
    );
  }

  return `${lines.join('\n')}\n`;
}

export function formatHumanOutput(report) {
  const lines = [
    `Dependency Admission Gate (${sanitizeText(report.mode)}) — ${sanitizeText(report.repo)} (${sanitizeText(report.base)} -> ${sanitizeText(report.head)})`,
    `  Budget: direct=${report.checks.budget.direct}${report.checks.budget.ceilingDirect !== null ? `/${report.checks.budget.ceilingDirect}` : ''}, lockfile=${report.checks.budget.lockfile}${report.checks.budget.ceilingLockfile !== null ? `/${report.checks.budget.ceilingLockfile}` : ''} [${report.checks.budget.status}]`,
    `  Lockfile integrity: [${report.checks.lockfile_integrity.status}]`,
    `  Install scripts: [${report.checks.install_scripts.status}]`,
    `  Retired packages: [${report.checks.retired_packages.status}]`,
    `  Soak gate (${report.checks.soak_gate.minAgeHours}h): checked=${report.checks.soak_gate.checkedPackages} [${report.checks.soak_gate.status}]`,
    `  OSV gate: checked=${report.checks.osv_gate.checkedPackages} [${report.checks.osv_gate.status}]`,
  ];

  if (report.checks.provenance_gate) {
    const pg = report.checks.provenance_gate;
    const slsaStr =
      pg.slsaCoveragePct !== null && pg.slsaCoveragePct !== undefined
        ? `, slsa=${pg.slsaAttested}/${pg.checkedPackages} (${pg.slsaCoveragePct}%)`
        : '';
    lines.push(
      `  Provenance & ECDSA: checked=${pg.checkedPackages}, verified=${pg.verifiedPackages}${slsaStr} [${pg.status}]`,
    );
  }
  if (report.checks.bom_alignment) {
    const bom = report.checks.bom_alignment;
    lines.push(
      `  Fleet BOM alignment: checked=${bom.checkedCount}, drift=${bom.driftCount}${bom.enforceBom ? ' (enforced)' : ' (advisory)'} [${bom.status}]`,
    );
  }

  for (const f of report.findings) {
    lines.push(`  - [${sanitizeText(f.severity).toUpperCase()}] (${sanitizeText(f.check)}/${sanitizeText(f.code)}) ${sanitizeText(f.detail)}`);
  }

  if (report.mode === 'observe') {
    if (report.findingsCount > 0) {
      lines.push(`[OBSERVE] ${report.findingsCount} finding(s) recorded (non-blocking)`);
    } else {
      lines.push('[OBSERVE] 0 findings (PASS)');
    }
  } else if (report.blocked) {
    lines.push(`[ENFORCE] ${report.errorCount} blocking finding(s) recorded (FAIL)`);
  } else {
    lines.push('[ENFORCE] 0 blocking findings (PASS)');
  }

  return `${lines.join('\n')}\n`;
}

function printUsage() {
  process.stdout.write(
    [
      'Usage: node deps-admission-gate.mjs [options]',
      '',
      'Options:',
      '  --base <git-ref>          Base git ref for diffing (default: origin/main)',
      '  --head <git-ref|WORKTREE> Head git ref or WORKTREE (default: WORKTREE)',
      '  --cwd <dir>               Target repository directory (default: cwd)',
      '  --repo <name>             Repo name for budget file lookup',
      '  --budget-file <path>      Path to dep-budget-baseline.json',
      '  --max-direct <int>        Explicit direct dependency ceiling override',
      '  --max-lockfile <int>      Explicit lockfile entry ceiling override',
      `  --retired <csv>           Retired package list (default: ${DEFAULT_RETIRED_PACKAGES.join(',')})`,
      '  --allow-retired <csv>     Comma-separated retired package exemptions',
      '  --first-party-pkg <name>  Optional first-party npm package name (requires --first-party-repo)',
      '  --first-party-repo <o/r>  Optional first-party GitHub owner/repo (requires --first-party-pkg)',
      `  --min-age-hours <float>   Minimum npm publish age in hours (default: ${DEFAULT_MIN_AGE_HOURS})`,
      '  --mode <observe|enforce>  Execution mode (default: observe)',
      '  --skip-network            Skip npm registry soak, OSV, and provenance queries',
      '  --bom <path>              Optional path to fleet-bom.json for BOM alignment check',
      '  --enforce-bom             Promote BOM drift findings to blocking errors in enforce mode',
      '  --json                    Emit structured JSON report to stdout',
      '  -h, --help                Show help',
      '',
    ].join('\n'),
  );
}

export async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`ERROR: ${sanitizeText(err.message)}\n`);
    return 2;
  }

  if (opts.help) {
    printUsage();
    return 0;
  }

  const report = await runAdmissionGate(opts);

  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, formatMarkdownSummary(report), 'utf8');
    } catch (err) {
      process.stderr.write(`WARNING: failed writing GITHUB_STEP_SUMMARY: ${sanitizeText(err.message)}\n`);
    }
  }

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(formatHumanOutput(report));
  }

  return report.exitCode;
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
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`FATAL: ${sanitizeText(err?.stack || err)}\n`);
      process.exitCode = 2;
    });
}
