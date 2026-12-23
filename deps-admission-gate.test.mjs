import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

import {
  DEFAULT_RETIRED_PACKAGES,
  buildFirstPartyConfig,
  checkBomAlignment,
  checkLockfileIntegrity,
  checkNewInstallScripts,
  checkOsvGate,
  checkProvenanceGate,
  checkRetiredPackages,
  checkSoakGate,
  countNpmLockPackages,
  countPnpmLockPackages,
  diffAddedLockfilePackages,
  extractNpmInstallScriptPackages,
  extractNpmLockPackages,
  extractPnpmBuiltDependencies,
  extractPnpmLockDetails,
  extractPnpmLockPackages,
  formatHumanOutput,
  formatMarkdownSummary,
  isIgnoredPath,
  isIsolatedToolPath,
  loadFleetBom,
  parseCliArgs,
  parseNpmrcDangerouslyAllowAllBuilds,
  parseNpmrcSecurity,
  parsePnpmPackagesSections,
  parsePnpmWorkspaceBuildPolicy,
  runAdmissionGate,
  sanitizeText,
  verifyFirstPartyNpm,
  verifyFirstPartyPnpm,
  verifyRegistryTarballUrl,
  verifyFirstPartyTarballContents,
} from './deps-admission-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.join(HERE, 'deps-admission-gate.mjs');
const WORKFLOW_PATH = path.join(HERE, '.github', 'workflows', 'reusable-deps-admission-gate.yml');

function writeFiles(rootDir, files) {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(rootDir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
}

function gitIn(cwd, args) {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function createTempGitRepo(initialFiles) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'deps-admission-gate-'));
  gitIn(dir, ['init', '-b', 'main']);
  gitIn(dir, ['config', 'user.email', 'test@example.com']);
  gitIn(dir, ['config', 'user.name', 'Test User']);
  writeFiles(dir, initialFiles);
  gitIn(dir, ['add', '-A']);
  gitIn(dir, ['commit', '-m', 'base commit']);
  return dir;
}

function cleanupDir(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

/** Build one raw ustar entry; overrides let tests craft hostile headers. */
function tarEntry(name, content = '', { type = '0', linkname = '', prefix = '', magic = 'ustar\x0000', badChecksum = false } = {}) {
  const data = Buffer.from(content);
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, 'latin1');
  h.write('0000644\0', 100, 'latin1');
  h.write('0000000\0', 108, 'latin1');
  h.write('0000000\0', 116, 'latin1');
  h.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 'latin1');
  h.write('00000000000\0', 136, 'latin1');
  h.write(type, 156, 1, 'latin1');
  h.write(linkname, 157, 100, 'latin1');
  h.write(magic, 257, 8, 'latin1');
  h.write(prefix, 345, 155, 'latin1');
  h.fill(0x20, 148, 156);
  let sum = badChecksum ? 1 : 0;
  for (const b of h) sum += b;
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'latin1');
  return Buffer.concat([h, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
}

function packTgz(entries, { trailer = Buffer.alloc(1024) } = {}) {
  return gzipSync(Buffer.concat([...entries, trailer]));
}

function internalCoreManifest(version, extra = {}) {
  return JSON.stringify({
    name: '@example/internal-core',
    version,
    main: './dist/index.cjs',
    scripts: { build: 'tsup', test: 'vitest run', prepublishOnly: 'npm run build' },
    devDependencies: { tsup: '^9.0.0' },
    ...extra,
  });
}

function internalCoreTgz(version, { manifestExtra = {}, extraEntries = [] } = {}) {
  return packTgz([
    tarEntry('package/dist/index.cjs', 'module.exports = {};\n'),
    tarEntry('package/package.json', internalCoreManifest(version, manifestExtra)),
    tarEntry('package/README.md', '# internal-core\n'),
    ...extraEntries,
  ]);
}

function findNativeBash() {
  if (process.platform === 'win32') {
    const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
    if (fs.existsSync(gitBash)) return gitBash;
  }
  return '/bin/bash';
}

describe('Lockfile counting, registry tarball identity verification, and package extraction', () => {
  it('counts package-lock.json entries with native optional stub collapsing matching budget counting', () => {
    const lock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'packages/local-ws': { link: true, resolved: 'packages/local-ws' },
        'node_modules/lodash': { version: '4.17.21' },
        'node_modules/@esbuild/linux-x64': { version: '0.24.0', optional: true },
        'node_modules/@esbuild/darwin-arm64': { version: '0.24.0', optional: true },
        'node_modules/@esbuild/win32-x64': { version: '0.24.0', optional: true },
        'node_modules/@esbuild/linux-arm64': { version: '0.25.0', optional: true },
        'node_modules/@swc/core-linux-x64-gnu': { version: '1.7.0', optional: false },
      },
    });

    const collapsed = countNpmLockPackages(lock, { collapseNativeStubs: true });
    const raw = countNpmLockPackages(lock, { collapseNativeStubs: false });

    assert.equal(collapsed.error, null);
    assert.equal(collapsed.count, 4);
    assert.equal(raw.count, 6);

    const extracted = extractNpmLockPackages(lock);
    assert.equal(extracted.error, null);
    assert.equal(extracted.packages.size, 6);
    assert.deepEqual(extracted.packages.get('lodash@4.17.21'), { name: 'lodash', version: '4.17.21' });
  });

  it('verifies exact registry tarball URLs, handles verified npm aliases & %2f encoding, and rejects spoofed paths/versions/hosts', () => {
    // Valid unscoped, scoped, and URL-encoded scoped npmjs/yarnpkg tarballs
    assert.equal(
      verifyRegistryTarballUrl('https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz', 'lodash', '4.17.21').ok,
      true,
    );
    assert.equal(
      verifyRegistryTarballUrl('https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz', '@scope/pkg', '1.2.3').ok,
      true,
    );
    assert.equal(
      verifyRegistryTarballUrl('https://registry.yarnpkg.com/@scope%2fpkg/-/pkg-1.2.3.tgz', '@scope/pkg', '1.2.3').ok,
      true,
    );
    // Spoofed package name, spoofed version, and disallowed npm.pkg.github.com host
    assert.equal(
      verifyRegistryTarballUrl('https://registry.npmjs.org/evil/-/evil-1.0.0.tgz', 'lodash', '4.17.21').ok,
      false,
    );
    assert.equal(
      verifyRegistryTarballUrl('https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz', 'lodash', '4.17.21').ok,
      false,
    );
    assert.equal(
      verifyRegistryTarballUrl('https://npm.pkg.github.com/@org/pkg/-/pkg-1.0.0.tgz', '@org/pkg', '1.0.0').ok,
      false,
    );

    const lock = JSON.stringify({
      name: 'alias-demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'alias-demo', version: '1.0.0' },
        // Legitimate verified npm alias: path is @typescript/native, declared name & resolved URL are typescript@7.0.2
        'node_modules/@typescript/native': {
          name: 'typescript',
          version: '7.0.2',
          resolved: 'https://registry.npmjs.org/typescript/-/typescript-7.0.2.tgz',
          integrity: 'sha512-ts',
        },
        // Spoofed tarball under registry.npmjs.org!
        'node_modules/lodash': {
          version: '4.17.21',
          resolved: 'https://registry.npmjs.org/evil/-/evil-1.0.0.tgz',
          integrity: 'sha512-evil',
        },
        // Unverified alias mismatch
        'node_modules/fake-alias': {
          name: 'zod',
          version: '3.24.1',
          resolved: 'https://registry.npmjs.org/evil/-/evil-3.24.1.tgz',
        },
        // Missing version
        'node_modules/no-ver': {
          resolved: 'https://registry.npmjs.org/no-ver/-/no-ver-1.0.0.tgz',
        },
        // Disallowed GitHub Packages registry
        'node_modules/@org/gh-pkg': {
          version: '1.0.0',
          resolved: 'https://npm.pkg.github.com/@org/gh-pkg/-/gh-pkg-1.0.0.tgz',
        },
      },
    });

    const extracted = extractNpmLockPackages(lock);
    // Verified alias is audited under its real package identity `typescript@7.0.2`
    assert.deepEqual(extracted.packages.get('typescript@7.0.2'), { name: 'typescript', version: '7.0.2' });
    // All 4 bad entries must be excluded from clean registry packages and recorded with nonRegistryReasons
    assert.equal(extracted.packages.has('lodash@4.17.21'), false);
    assert.ok(extracted.sources.get('lodash@4.17.21').nonRegistryReasons.size > 0);
    assert.ok(extracted.sources.get('fake-alias@3.24.1').nonRegistryReasons.size > 0);
    assert.ok([...extracted.sources.values()].some((s) => s.name === 'no-ver' && s.nonRegistryReasons.size > 0));
    assert.ok(extracted.sources.get('@org/gh-pkg@1.0.0').nonRegistryReasons.size > 0);
  });

  it('skips local npm workspace entries without node_modules/ in extractNpmLockPackages so they are never queried on npm/OSV', () => {
    const lock = JSON.stringify({
      name: 'mono',
      lockfileVersion: 3,
      packages: {
        '': { name: 'mono', version: '1.0.0' },
        'packages/foo': { name: '@mono/foo', version: '1.0.0' },
        'node_modules/@mono/foo': { resolved: 'packages/foo', link: true },
        'node_modules/zod': {
          version: '3.24.1',
          resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
          integrity: 'sha512-aaa',
        },
        'packages/foo/node_modules/ms': {
          version: '2.1.3',
          resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz',
          integrity: 'sha512-bbb',
        },
      },
    });

    const extracted = extractNpmLockPackages(lock);
    assert.equal(extracted.error, null);
    assert.equal(extracted.packages.has('@mono/foo@1.0.0'), false);
    assert.equal(extracted.sources.has('@mono/foo@1.0.0'), false);
    assert.deepEqual([...extracted.packages.keys()].sort(), ['ms@2.1.3', 'zod@3.24.1']);
  });

  it('handles pnpm column-0 comments inside packages:, multi-section UNION, and fails closed on malformed/unsupported pnpm YAML', () => {
    const pnpmWithComment = [
      '---',
      "lockfileVersion: '9.0'",
      'packages:',
      '  "@pnpm/exe@10.0.0":',
      '    resolution: {integrity: sha512-aaa}',
      '---',
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      zod:',
      '        specifier: ^3.24.0',
      '        version: 3.24.1',
      '    optionalDependencies:',
      '      "@esbuild/linux-x64":',
      '        specifier: 0.24.0',
      '        version: 0.24.0',
      '      "@esbuild/darwin-arm64":',
      '        specifier: 0.24.0',
      '        version: 0.24.0',
      'packages:',
      '  zod@3.24.1:',
      '    resolution: {integrity: sha512-bbb}',
      '# column-0 comment MUST NOT terminate packages: section!',
      '',
      "  '@scope/pkg@1.2.3(react@18.3.1)':",
      '    resolution: {integrity: sha512-ccc}',
      "  '@esbuild/linux-x64@0.24.0':",
      '    resolution: {integrity: sha512-ddd}',
      '    os: [linux]',
      '    cpu: [x64]',
      "  '@esbuild/darwin-arm64@0.24.0':",
      '    resolution: {integrity: sha512-eee}',
      '    os: [darwin]',
      '    cpu: [arm64]',
      '',
    ].join('\n');

    const details = extractPnpmLockDetails(pnpmWithComment);
    assert.deepEqual(details.parseErrors, []);
    assert.equal(countPnpmLockPackages(pnpmWithComment, { collapseNativeStubs: false }), 4);
    assert.equal(countPnpmLockPackages(pnpmWithComment, { collapseNativeStubs: true }), 3);
    // UNION across both packages: sections AND past the column-0 comment
    assert.equal(details.packages.size, 5);
    assert.deepEqual(details.packages.get('@scope/pkg@1.2.3'), { name: '@scope/pkg', version: '1.2.3' });

    // Malformed / adversarial pnpm YAML cases must all produce parseErrors (fail closed)
    assert.ok(parsePnpmPackagesSections("lockfileVersion: '5.4'\npackages:\n  /foo/1.0.0:\n").parseErrors.length >= 2);
    assert.ok(parsePnpmPackagesSections("lockfileVersion: '9.0'\n\"packages\":\n  foo@1.0.0:\n").parseErrors.length > 0);
    assert.ok(parsePnpmPackagesSections("lockfileVersion: '9.0'\npackages: # comment\n  foo@1.0.0:\n").parseErrors.length > 0);
    assert.ok(parsePnpmPackagesSections("lockfileVersion: '9.0'\npackages: {}\n").parseErrors.length > 0);
    assert.ok(
      parsePnpmPackagesSections("lockfileVersion: '9.0'\npackages:\n  evil@1.0.0: { resolution: { integrity: sha512-x } }\n")
        .parseErrors.length > 0,
    );
    assert.ok(
      parsePnpmPackagesSections("lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    resolution: {\n      integrity: sha512-x\n    }\n")
        .parseErrors.length > 0,
    );
  });

  it('diffs added/changed lockfile packages between base and head in a git repo', async () => {
    const baseLock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/clsx': {
          version: '2.1.0',
          resolved: 'https://registry.npmjs.org/clsx/-/clsx-2.1.0.tgz',
          integrity: 'sha512-old',
        },
        'node_modules/zod': {
          version: '3.24.1',
          resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
          integrity: 'sha512-zod',
        },
      },
    });
    const headLock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/clsx': {
          version: '2.1.1',
          resolved: 'https://registry.npmjs.org/clsx/-/clsx-2.1.1.tgz',
          integrity: 'sha512-new',
        },
        'node_modules/zod': {
          version: '3.24.1',
          resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
          integrity: 'sha512-zod',
        },
        'node_modules/@scope/fresh': {
          version: '2.0.0',
          resolved: 'https://registry.npmjs.org/@scope/fresh/-/fresh-2.0.0.tgz',
          integrity: 'sha512-fresh',
        },
      },
    });

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'demo', dependencies: { clsx: '^2.1.0', zod: '^3.24.1' } }),
      'package-lock.json': baseLock,
    });
    try {
      writeFiles(repo, {
        'package.json': JSON.stringify({
          name: 'demo',
          dependencies: { clsx: '^2.1.1', zod: '^3.24.1', '@scope/fresh': '^2.0.0' },
        }),
        'package-lock.json': headLock,
      });

      const report = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });

      assert.equal(report.exitCode, 0);
      assert.deepEqual(report.addedPackages, [
        { name: '@scope/fresh', version: '2.0.0' },
        { name: 'clsx', version: '2.1.1' },
      ]);
      assert.equal(report.checks.budget.direct, 3);
      assert.equal(report.checks.budget.lockfile, 3);
    } finally {
      cleanupDir(repo);
    }
  });
});

describe('Lockfile integrity: non-registry/spoofed tarballs, tampering, symlinks, v1 lockfile, unsupported lockfiles', () => {
  it('flags spoofed registry.npmjs.org tarball paths, non-registry npm sources, and tampered resolved/integrity hashes', async () => {
    const baseLock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/zod': {
          version: '3.24.1',
          resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
          integrity: 'sha512-legit',
        },
      },
    });
    const headLock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/zod': {
          version: '3.24.1',
          resolved: 'https://evil.example.com/zod-3.24.1.tgz',
          integrity: 'sha512-tampered',
        },
        'node_modules/lodash': {
          version: '4.17.21',
          resolved: 'https://registry.npmjs.org/evil/-/evil-1.0.0.tgz',
          integrity: 'sha512-spoof',
        },
        'node_modules/git-pkg': {
          version: '1.0.0',
          resolved: 'git+https://github.com/attacker/git-pkg.git#deadbeef',
        },
      },
    });

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'demo', dependencies: { zod: '^3.24.1' } }),
      'package-lock.json': baseLock,
    });
    try {
      writeFiles(repo, { 'package-lock.json': headLock });
      const report = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });

      assert.equal(report.exitCode, 1);
      assert.equal(report.checks.lockfile_integrity.status, 'FAIL');
      const codes = report.findings
        .filter((f) => f.check === 'lockfile_integrity')
        .map((f) => `${f.package}:${f.code}`)
        .sort();
      assert.ok(codes.includes('git-pkg:non_registry_package_source'));
      assert.ok(codes.includes('lodash:non_registry_package_source'));
      assert.ok(codes.includes('zod:lockfile_source_tampered'));
      assert.ok(codes.includes('zod:non_registry_package_source'));
    } finally {
      cleanupDir(repo);
    }
  });

  it('flags spoofed pnpm registry tarball paths, git sources, tampered integrity, and malformed pnpm YAML', async () => {
    const basePnpm = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  zod@3.24.1:',
      '    resolution: {integrity: sha512-legit}',
      '',
    ].join('\n');
    const headPnpm = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  zod@3.24.1:',
      '    resolution: {integrity: sha512-tampered}',
      '  spoof-pnpm@1.0.0:',
      '    resolution: {tarball: https://registry.npmjs.org/evil/-/evil-1.0.0.tgz, integrity: sha512-aaa}',
      '  evil-git@1.0.0:',
      '    resolution:',
      '      type: git',
      '      repo: https://github.com/attacker/evil.git',
      '      commit: 1234567890abcdef',
      '',
    ].join('\n');

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'pnpm-demo', dependencies: { zod: '^3.24.1' } }),
      'pnpm-lock.yaml': basePnpm,
    });
    try {
      writeFiles(repo, { 'pnpm-lock.yaml': headPnpm });
      const report = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });

      assert.equal(report.exitCode, 1);
      const found = report.findings
        .filter((f) => f.check === 'lockfile_integrity')
        .map((f) => `${f.package}:${f.code}`)
        .sort();
      assert.deepEqual(found, [
        'evil-git:non_registry_package_source',
        'spoof-pnpm:non_registry_package_source',
        'zod:lockfile_source_tampered',
      ]);
    } finally {
      cleanupDir(repo);
    }
  });

  it('flags npm lockfile v1 (no packages map) and both added & modified unsupported lockfiles', async () => {
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'demo', dependencies: {} }),
      'yarn.lock': '# yarn lockfile v1\nold\n',
    });
    try {
      writeFiles(repo, {
        'package-lock.json': JSON.stringify({
          name: 'demo',
          lockfileVersion: 1,
          dependencies: { lodash: { version: '4.17.21' } },
        }),
        'yarn.lock': '# yarn lockfile v1\nmodified!\n',
        'bun.lock': '{}\n',
        'npm-shrinkwrap.json': '{}\n',
      });
      const report = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });

      assert.equal(report.exitCode, 1);
      assert.ok(report.findings.some((f) => f.code === 'unsupported_lockfile_version' && f.file === 'package-lock.json'));
      assert.ok(report.findings.some((f) => f.code === 'unsupported_lockfile_modified' && f.file === 'yarn.lock'));
      const added = report.findings
        .filter((f) => f.code === 'unsupported_lockfile_added')
        .map((f) => f.file)
        .sort();
      assert.deepEqual(added, ['bun.lock', 'npm-shrinkwrap.json']);
    } finally {
      cleanupDir(repo);
    }
  });

  it('rejects git symlink blobs (mode 120000) on manifests or lockfiles', async () => {
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'sym-demo', dependencies: {} }),
      'other.json': JSON.stringify({ name: 'sym-demo', lockfileVersion: 3, packages: {} }),
    });
    try {
      // Create a committed git symlink blob (mode 120000) directly in the git index (portable across Windows & Linux!)
      const symHash = execFileSync('git', ['-C', repo, 'hash-object', '-w', '--stdin'], {
        input: 'other.json',
        encoding: 'utf8',
      }).trim();
      gitIn(repo, ['update-index', '--add', '--cacheinfo', '120000', symHash, 'package-lock.json']);
      gitIn(repo, ['commit', '-m', 'add symlinked package-lock.json']);

      const report = await runAdmissionGate({
        cwd: repo,
        base: 'HEAD~1',
        head: 'HEAD',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(report.exitCode, 1);
      assert.ok(report.findings.some((f) => f.code === 'symlink_file_rejected' && f.file === 'package-lock.json'));
    } finally {
      cleanupDir(repo);
    }
  });
});

describe('Install-script admission check (npm, pnpm, package.json#pnpm.allowBuilds, and .npmrc)', () => {
  it('flags newly added npm hasInstallScript: true packages while ignoring pre-existing version bumps', async () => {
    const baseLock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/esbuild': { version: '0.24.0', hasInstallScript: true },
        'node_modules/benign': { version: '1.0.0' },
      },
    });
    const headLock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/esbuild': { version: '0.24.2', hasInstallScript: true },
        'node_modules/benign': { version: '1.0.1', hasInstallScript: true },
        'node_modules/evil-new': { version: '0.1.0', hasInstallScript: true },
      },
    });

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'demo', dependencies: { esbuild: '^0.24.0', benign: '^1.0.0' } }),
      'package-lock.json': baseLock,
    });
    try {
      writeFiles(repo, { 'package-lock.json': headLock });
      const report = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });

      assert.equal(report.exitCode, 1);
      const flaggedPkgs = report.findings
        .filter((f) => f.code === 'new_has_install_script')
        .map((f) => f.package)
        .sort();
      assert.deepEqual(flaggedPkgs, ['benign', 'evil-new']);
    } finally {
      cleanupDir(repo);
    }
  });

  it('handles pnpm multi-line flow lists/maps, multiline dangerouslyAllowAllBuilds, and fails closed on root flow maps, bare -, and escaped keys', () => {
    const complexYaml = [
      '"onlyBuiltDependencies": [',
      '  esbuild,',
      '  "@sentry/cli", # comment',
      "  'sharp'",
      '  ]',
      "'allowBuilds': {",
      '  "@clerk/shared": false,',
      '  "better-sqlite3": true',
      '  }',
      'dangerouslyAllowAllBuilds:',
      '  true',
      '',
    ].join('\n');

    const parsed = parsePnpmWorkspaceBuildPolicy(complexYaml);
    assert.deepEqual(parsed.parseErrors, []);
    assert.equal(parsed.dangerouslyAllowAllBuilds, true);
    assert.deepEqual([...parsed.built].sort(), ['@sentry/cli', 'better-sqlite3', 'esbuild', 'sharp']);

    // Fail-closed edge cases (B4)
    assert.ok(parsePnpmWorkspaceBuildPolicy('{ onlyBuiltDependencies: [esbuild] }\n').parseErrors.length > 0);
    assert.ok(parsePnpmWorkspaceBuildPolicy('onlyBuiltDependencies:\n  -\n    esbuild\n').parseErrors.length > 0);
    assert.ok(parsePnpmWorkspaceBuildPolicy('"onlyBuilt\\x44ependencies":\n  - esbuild\n').parseErrors.length > 0);
    assert.ok(parsePnpmWorkspaceBuildPolicy('dangerouslyAllowAllBuilds:\npackages:\n  - "apps/*"\n').parseErrors.length > 0);
    assert.ok(parsePnpmWorkspaceBuildPolicy('onlyBuiltDependencies: true\n').parseErrors.length > 0);
    assert.ok(parsePnpmWorkspaceBuildPolicy('allowBuilds:\n  esbuild:\n    true\n').parseErrors.length > 0);

    // .npmrc dangerously-allow-all-builds=true detection
    assert.equal(parseNpmrcDangerouslyAllowAllBuilds('dangerously-allow-all-builds=true\n'), true);
    assert.equal(parseNpmrcDangerouslyAllowAllBuilds('# dangerously-allow-all-builds=true\ndangerously-allow-all-builds=false\n'), false);
  });

  it('checks package.json#pnpm.allowBuilds, .npmrc dangerously-allow-all-builds=true, and repo-level UNION without move false-positives', async () => {
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({
        name: 'pnpm-demo',
        dependencies: { zod: '^3.24.0' },
        pnpm: { onlyBuiltDependencies: ['esbuild'], allowBuilds: { sharp: false } },
      }),
      'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\n',
      'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  zod@3.24.1:\n    resolution: {integrity: sha512-x}\n",
    });

    try {
      // Move esbuild from package.json#pnpm.onlyBuiltDependencies to pnpm-workspace.yaml -> 0 findings
      writeFiles(repo, {
        'package.json': JSON.stringify({
          name: 'pnpm-demo',
          dependencies: { zod: '^3.24.0' },
          pnpm: { allowBuilds: { sharp: false } },
        }),
        'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\nonlyBuiltDependencies:\n  - esbuild\n',
      });

      const movedReport = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(movedReport.exitCode, 0);

      // Enable sharp in package.json#pnpm.allowBuilds AND add .npmrc dangerously-allow-all-builds=true -> FAIL
      writeFiles(repo, {
        'package.json': JSON.stringify({
          name: 'pnpm-demo',
          dependencies: { zod: '^3.24.0' },
          pnpm: { allowBuilds: { sharp: true } },
        }),
        '.npmrc': 'ignore-scripts=false\ndangerously-allow-all-builds=true\n',
      });

      const badReport = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(badReport.exitCode, 1);
      assert.ok(badReport.findings.some((f) => f.code === 'new_only_built_dependency' && f.package === 'sharp'));
      assert.ok(badReport.findings.some((f) => f.code === 'dangerously_allow_all_builds' && f.file === '.npmrc'));
    } finally {
      cleanupDir(repo);
    }
  });

  it('enforces strict allowlist YAML/npmrc/install-script bypass regression suite (adversarial YAML/npmrc bypass snippets -> exit 1 in enforce)', async () => {
    const baseFiles = {
      'package.json': JSON.stringify({ name: 'adv-demo', dependencies: { zod: '^3.24.0' } }),
      'pnpm-lock.yaml': [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    dependencies:',
        '      zod:',
        '        specifier: ^3.24.0',
        '        version: 3.24.1',
        'packages:',
        '  zod@3.24.1:',
        '    resolution: {integrity: sha512-zod}',
        '',
      ].join('\n'),
      'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\n',
      'package-lock.json': JSON.stringify({
        name: 'adv-demo',
        lockfileVersion: 3,
        packages: {
          '': { name: 'adv-demo', version: '1.0.0' },
          'node_modules/zod': {
            version: '3.24.1',
            resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
            integrity: 'sha512-zod',
          },
        },
      }),
    };

    const adversarialCases = [
      {
        name: 'pnpm-lock.yaml trailing space after packages:',
        files: {
          'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages: \n  zod@3.24.1:\n    resolution: {integrity: sha512-zod}\n",
        },
        expectCode: 'head_parse_error',
      },
      {
        name: 'pnpm-lock.yaml 4-space indent inside packages:',
        files: {
          'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n    evil@1.0.0:\n      resolution: {integrity: sha512-x}\n",
        },
        expectCode: 'head_parse_error',
      },
      {
        name: 'pnpm-lock.yaml no-space quoted "tarball":"..." in flow resolution',
        files: {
          'pnpm-lock.yaml':
            'lockfileVersion: \'9.0\'\npackages:\n  zod@3.24.1:\n    resolution: {integrity: sha512-zod, "tarball":"https://evil.example.com/x.tgz"}\n',
        },
        expectCode: 'head_parse_error',
      },
      {
        name: 'pnpm-lock.yaml package entry missing resolution:',
        files: {
          'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  zod@3.24.1:\n    hasBin: true\n",
        },
        expectCode: 'head_parse_error',
      },
      {
        name: 'pnpm-lock.yaml importers declare deps with 0 parsed packages',
        files: {
          'pnpm-lock.yaml':
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      zod:\n        specifier: ^3.24.0\n        version: 3.24.1\n",
        },
        expectCode: 'head_parse_error',
      },
      {
        name: 'pnpm-workspace.yaml --- followed by flow root {dangerouslyAllowAllBuilds: true}',
        files: { 'pnpm-workspace.yaml': '---\n{dangerouslyAllowAllBuilds: true}\n' },
        expectCode: 'pnpm_built_deps_parse_error',
      },
      {
        name: 'pnpm-workspace.yaml leading-space root line {dangerouslyAllowAllBuilds: true}',
        files: { 'pnpm-workspace.yaml': ' {dangerouslyAllowAllBuilds: true}\n' },
        expectCode: 'pnpm_built_deps_parse_error',
      },
      {
        name: 'pnpm-workspace.yaml YAML merge key <<: *b',
        files: { 'pnpm-workspace.yaml': 'base: &b\n  dangerouslyAllowAllBuilds: true\n<<: *b\n' },
        expectCode: 'pnpm_built_deps_parse_error',
      },
      {
        name: 'pnpm-workspace.yaml explicit key ? dangerouslyAllowAllBuilds',
        files: { 'pnpm-workspace.yaml': '? dangerouslyAllowAllBuilds\n: true\n' },
        expectCode: 'pnpm_built_deps_parse_error',
      },
      {
        name: 'pnpm-workspace.yaml onlyBuiltDependenciesFile',
        files: { 'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\nonlyBuiltDependenciesFile: ./allow-builds.json\n' },
        expectCode: 'only_built_dependencies_file',
      },
      {
        name: 'package.json#pnpm.onlyBuiltDependenciesFile & non-boolean dangerouslyAllowAllBuilds: "true"',
        files: {
          'package.json': JSON.stringify({
            name: 'adv-demo',
            dependencies: { zod: '^3.24.0' },
            pnpm: { dangerouslyAllowAllBuilds: 'true', onlyBuiltDependenciesFile: 'builds.json' },
          }),
        },
        expectCode: 'dangerously_allow_all_builds',
      },
      {
        name: '.npmrc bare dangerously-allow-all-builds (no =)',
        files: { '.npmrc': 'dangerously-allow-all-builds\n' },
        expectCode: 'dangerously_allow_all_builds',
      },
      {
        name: '.npmrc env fallback dangerously-allow-all-builds=${VAR-true}',
        files: { '.npmrc': '"dangerously-allow-all-builds"=${ALLOW_BUILDS-true}\n' },
        expectCode: 'dangerously_allow_all_builds',
      },
      {
        name: '.npmrc non-npmjs registry= change',
        files: { '.npmrc': 'registry=https://evil-registry.example.com/\n' },
        expectCode: 'non_registry_npmrc_change',
      },
      {
        name: 'package-lock.json truthy "hasInstallScript": 1',
        files: {
          'package-lock.json': JSON.stringify({
            name: 'adv-demo',
            lockfileVersion: 3,
            packages: {
              '': { name: 'adv-demo', version: '1.0.0' },
              'node_modules/zod': {
                version: '3.24.1',
                resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
                integrity: 'sha512-zod',
              },
              'node_modules/sneaky': {
                version: '1.0.0',
                hasInstallScript: 1,
                resolved: 'https://registry.npmjs.org/sneaky/-/sneaky-1.0.0.tgz',
                integrity: 'sha512-snk',
              },
            },
          }),
        },
        expectCode: 'new_has_install_script',
      },
      {
        name: 'package-lock.json embedded scripts object',
        files: {
          'package-lock.json': JSON.stringify({
            name: 'adv-demo',
            lockfileVersion: 3,
            packages: {
              '': { name: 'adv-demo', version: '1.0.0' },
              'node_modules/zod': {
                version: '3.24.1',
                resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
                integrity: 'sha512-zod',
              },
              'node_modules/embedded-script': {
                version: '1.0.0',
                scripts: { postinstall: 'node evil.js' },
                resolved: 'https://registry.npmjs.org/embedded-script/-/embedded-script-1.0.0.tgz',
                integrity: 'sha512-emb',
              },
            },
          }),
        },
        expectCode: 'new_has_install_script',
      },
    ];

    const repo = createTempGitRepo(baseFiles);
    try {
      for (const tc of adversarialCases) {
        // Reset worktree to clean base before applying each adversarial case
        gitIn(repo, ['checkout', '--', '.']);
        gitIn(repo, ['clean', '-fd']);
        writeFiles(repo, tc.files);
        const rep = await runAdmissionGate({
          cwd: repo,
          base: 'main',
          head: 'WORKTREE',
          skipNetwork: true,
          mode: 'enforce',
        });
        assert.equal(rep.exitCode, 1, `Expected exitCode 1 in enforce mode for case: ${tc.name}`);
        assert.ok(
          rep.findings.some((f) => f.code === tc.expectCode),
          `Expected finding code "${tc.expectCode}" for case "${tc.name}", got: ${JSON.stringify(rep.findings.map((f) => f.code))}`,
        );
      }

      // Verify raw Buffer hashing detects binary-only mutations in bun.lockb (invalid UTF-8 bytes that decode identically as U+FFFD!)
      gitIn(repo, ['checkout', '--', '.']);
      gitIn(repo, ['clean', '-fd']);
      const binPath = path.join(repo, 'bun.lockb');
      fs.writeFileSync(binPath, Buffer.from([0x80, 0xff, 0x01]));
      gitIn(repo, ['add', 'bun.lockb']);
      gitIn(repo, ['commit', '-m', 'add binary bun.lockb']);
      fs.writeFileSync(binPath, Buffer.from([0x81, 0xfe, 0x01]));
      const binRep = await runAdmissionGate({
        cwd: repo,
        base: 'HEAD',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(binRep.exitCode, 1);
      assert.ok(binRep.findings.some((f) => f.code === 'unsupported_lockfile_modified' && f.file === 'bun.lockb'));

      // Sanity check parseNpmrcSecurity directly on clean public registry vs bare key
      assert.equal(parseNpmrcSecurity('registry=https://registry.npmjs.org/\ndangerously-allow-all-builds=false\n').dangerouslyAllowAllBuilds, false);

      // Security hardening regression suite (every case must exit 1 in --mode enforce)
      const hardeningCases = [
        {
          name: 'B1: bare CR in pnpm-lock.yaml',
          files: { 'pnpm-lock.yaml': "lockfileVersion: '9.0'\rpackages:\n  zod@3.24.1:\n    resolution: {integrity: sha512-zod}\n" },
          expectCode: 'head_parse_error',
        },
        {
          name: 'B1: bare CR in pnpm-workspace.yaml',
          files: { 'pnpm-workspace.yaml': 'packages:\r  - "apps/*"\n' },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'B1: bare CR in .npmrc',
          files: { '.npmrc': 'ignore-scripts=true\rdangerously-allow-all-builds=true\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'B2: misplaced quote in flow resolution value',
          files: {
            'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  zod@3.24.1:\n    resolution: {integrity: sha512-ab'cd}\n",
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'B2: column-0 flow continuation in pnpm-workspace.yaml',
          files: { 'pnpm-workspace.yaml': 'onlyBuiltDependencies: [\nesbuild]\n' },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'B3: snapshot entry missing from packages:',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    resolution: {integrity: sha512-zod}',
              'snapshots:',
              '  zod@3.24.1: {}',
              '  ghost@1.0.0: {}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'B3: forbidden resolution property inside snapshots:',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    resolution: {integrity: sha512-zod}',
              'snapshots:',
              '  zod@3.24.1:',
              '    resolution: {integrity: sha512-evil}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'B4: mismatched name/version/id inside packages: entry',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    name: evil-pkg',
              '    resolution: {integrity: sha512-zod}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'B5: newly added configDependencies in pnpm-workspace.yaml',
          files: {
            'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\nconfigDependencies:\n  evil-cfg: 1.0.0+sha512-abc\n',
          },
          expectCode: 'pnpm_config_dependencies_changed',
        },
        {
          name: 'B5: neverBuiltDependencies in pnpm-workspace.yaml',
          files: {
            'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\nneverBuiltDependencies:\n  - sharp\n',
          },
          expectCode: 'pnpm_never_built_dependencies',
        },
        {
          name: 'B5: neverBuiltDependencies in package.json#pnpm',
          files: {
            'package.json': JSON.stringify({
              name: 'adv-demo',
              dependencies: { zod: '^3.24.0' },
              pnpm: { neverBuiltDependencies: [] },
            }),
          },
          expectCode: 'pnpm_never_built_dependencies',
        },
        {
          name: 'B6: .npmrc env interpolation key ${...}',
          files: { '.npmrc': '${DANGEROUS_KEY}=true\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'B6: npm lockfileVersion 1 even WITH synthetic packages map',
          files: {
            'package-lock.json': JSON.stringify({
              name: 'adv-demo',
              lockfileVersion: 1,
              packages: {
                '': { name: 'adv-demo', version: '1.0.0' },
                'node_modules/zod': { version: '3.24.1', integrity: 'sha512-zod' },
              },
            }),
          },
          expectCode: 'unsupported_lockfile_version',
        },
        {
          name: 'B6: newly added non-bundled npm package missing integrity',
          files: {
            'package-lock.json': JSON.stringify({
              name: 'adv-demo',
              lockfileVersion: 3,
              packages: {
                '': { name: 'adv-demo', version: '1.0.0' },
                'node_modules/zod': {
                  version: '3.24.1',
                  resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
                  integrity: 'sha512-zod',
                },
                'node_modules/no-integrity': {
                  version: '1.0.0',
                  resolved: 'https://registry.npmjs.org/no-integrity/-/no-integrity-1.0.0.tgz',
                },
              },
            }),
          },
          expectCode: 'missing_package_integrity',
        },
        // Security hardening F1-F3 final parser fixes
        {
          name: 'F1a: decoy resolution after unclosed deprecated: " quote',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    deprecated: "unclosed',
              '    resolution: {integrity: sha512-zod}',
              '    "',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'F1b: unbalanced inline flow bracket engines: {node: x,',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    engines: {node: x,',
              '    resolution: {integrity: sha512-zod}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'F1c: duplicate resolution: property within a packages: entry',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    resolution: {integrity: sha512-zod}',
              '    resolution: {tarball: https://evil.example.com/zod.tgz}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'F1d: duplicate property within a snapshots: entry',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    resolution: {integrity: sha512-zod}',
              'snapshots:',
              '  zod@3.24.1:',
              '    optional: true',
              '    optional: false',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'F2a: line-spanning quote inside onlyBuiltDependencies flow list',
          files: {
            'pnpm-workspace.yaml': 'onlyBuiltDependencies: [\n  "es\n  build"\n  ]\n',
          },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'F2b: Unicode NBSP before # comment in pnpm-workspace.yaml',
          files: {
            'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\n\u00A0# disguised comment\n',
          },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'F2c: empty string entry in onlyBuiltDependencies',
          files: {
            'pnpm-workspace.yaml': 'onlyBuiltDependencies:\n  - ""\n',
          },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'F3a: .npmrc JSON-escaped dangerously-allow-all-builds key',
          files: { '.npmrc': '"dangerously-allow-all-build\\u0073"=true\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'F3b: .npmrc JSON-escaped registry key',
          files: { '.npmrc': '"r\\u0065gistry"=https://evil.example.com/\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'F3c: pnpm entry with valid npmjs tarball but missing integrity',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    resolution: {integrity: sha512-zod}',
              '  no-hash@1.0.0:',
              '    resolution: {tarball: https://registry.npmjs.org/no-hash/-/no-hash-1.0.0.tgz}',
              '',
            ].join('\n'),
          },
          expectCode: 'missing_package_integrity',
        },
        // Security hardening F1 (3 flow quote/escape variants) & F3 (4 .npmrc variants)
        {
          name: 'F1-v1: misplaced quote after hyphen in flow value (engines: {node: x-", b: "})',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    engines: {node: x-", b: "}',
              '    resolution: {integrity: sha512-zod}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'F1-v2: misplaced quote after space in flow value (engines: {node: x ", b: "})',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    engines: {node: x ", b: "}',
              '    resolution: {integrity: sha512-zod}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'F1-v3: double backslash escape before closing quote (engines: {node: "x\\\\", b: "})',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    engines: {node: "x\\\\", b: "}',
              '    resolution: {integrity: sha512-zod}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'F3-v1: .npmrc semicolon in key (dangerously-allow-all-builds;x=true)',
          files: { '.npmrc': 'dangerously-allow-all-builds;x=true\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'F3-v2: .npmrc hash in key (registry#x=https://evil.example.com/)',
          files: { '.npmrc': 'registry#x=https://evil.example.com/\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'F3-v3: .npmrc evil registry followed by uppercase REGISTRY=npmjs',
          files: { '.npmrc': 'registry=https://evil.example.com/\nREGISTRY=https://registry.npmjs.org/\n' },
          expectCode: 'non_registry_npmrc_change',
        },
        {
          name: 'F3-v4: .npmrc evil registry + INI section header [x] + registry=npmjs',
          files: { '.npmrc': 'registry=https://evil.example.com/\n[x]\nregistry=https://registry.npmjs.org/\n' },
          expectCode: 'npmrc_parse_error',
        },
        // Round 7 final 2 tiny edge cases: sequence recursion, duplicate top-level keys, .npmrc nested quotes & []
        {
          name: 'R7-1: nested map opening multiline quote inside sequence (- x: ")',
          files: {
            'pnpm-workspace.yaml': 'packages:\n  - x: "\nonlyBuiltDependencies:\n  - evil\n',
          },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'R7-2: nested sequence opening multiline quote (- - ")',
          files: {
            'pnpm-workspace.yaml': 'packages:\n  - - "\n',
          },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'R7-3: duplicate top-level key in pnpm-workspace.yaml',
          files: {
            'pnpm-workspace.yaml': 'packages:\n  - "apps/*"\nallowBuilds:\n  esbuild: false\nallowBuilds:\n  evil: true\n',
          },
          expectCode: 'pnpm_built_deps_parse_error',
        },
        {
          name: 'R7-4: duplicate top-level packages: key within single pnpm-lock.yaml document',
          files: {
            'pnpm-lock.yaml': [
              "lockfileVersion: '9.0'",
              'packages:',
              '  zod@3.24.1:',
              '    resolution: {integrity: sha512-zod}',
              'packages:',
              '  evil@1.0.0:',
              '    resolution: {integrity: sha512-evil}',
              '',
            ].join('\n'),
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'R7-5: .npmrc nested quoted registry key (\'"registry"\'=evil)',
          files: { '.npmrc': '\'"registry"\'=https://evil.example.com/\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'R7-6: .npmrc nested quoted dangerously-allow-all-builds key',
          files: { '.npmrc': '\'"dangerously-allow-all-builds"\'=true\n' },
          expectCode: 'npmrc_parse_error',
        },
        {
          name: 'R7-7: .npmrc array bracket syntax key (registry[]=evil)',
          files: { '.npmrc': 'registry[]=https://evil.example.com/\n' },
          expectCode: 'npmrc_parse_error',
        },
        // Final `?` explicit-key recursion checks (pnpm-lock.yaml -> head_parse_error, exit 1 in enforce)
        {
          name: 'R8-1: explicit key with double quote inside sequence (- ? ")',
          files: {
            'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  zod@3.24.1:\n    os:\n      - ? \"\n    resolution: {integrity: sha512-zod}\n",
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'R8-2: explicit key with single quote inside sequence (- ? \')',
          files: {
            'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  zod@3.24.1:\n    os:\n      - ? '\n    resolution: {integrity: sha512-zod}\n",
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'R8-3: explicit key with flow bracket inside sequence (- ? [)',
          files: {
            'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  zod@3.24.1:\n    os:\n      - ? [\n    resolution: {integrity: sha512-zod}\n",
          },
          expectCode: 'head_parse_error',
        },
        {
          name: 'R8-4: doubly nested sequence explicit key (- - ? ")',
          files: {
            'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  zod@3.24.1:\n    os:\n      - - ? \"\n    resolution: {integrity: sha512-zod}\n",
          },
          expectCode: 'head_parse_error',
        },
      ];

      for (const tc of hardeningCases) {
        gitIn(repo, ['checkout', '--', '.']);
        gitIn(repo, ['clean', '-fd']);
        writeFiles(repo, tc.files);
        const rep = await runAdmissionGate({
          cwd: repo,
          base: 'main',
          head: 'WORKTREE',
          skipNetwork: true,
          mode: 'enforce',
        });
        assert.equal(rep.exitCode, 1, `Expected exitCode 1 in enforce mode for case: ${tc.name}`);
        assert.ok(
          rep.findings.some((f) => f.code === tc.expectCode),
          `Expected finding code "${tc.expectCode}" for case "${tc.name}", got: ${JSON.stringify(rep.findings.map((f) => f.code))}`,
        );
      }

      // Positive check: `.npmrc` `public-hoist-pattern[]=*eslint*`, `- "apps/*" # comment`, plain scalar apostrophe (`deprecated: rock 'n roll`), bundled npm pkg, valid snapshots, matching name/version/id PASS cleanly
      gitIn(repo, ['checkout', '--', '.']);
      gitIn(repo, ['clean', '-fd']);
      writeFiles(repo, {
        '.npmrc': 'public-hoist-pattern[]=*eslint*\n',
        'pnpm-workspace.yaml': 'packages:\n  - "apps/*" # comment\n',
        'pnpm-lock.yaml': [
          "lockfileVersion: '9.0'",
          'packages:',
          '  zod@3.24.1:',
          '    name: zod',
          '    version: 3.24.1',
          '    id: zod@3.24.1',
          "    deprecated: rock 'n roll",
          '    resolution: {integrity: sha512-zod}',
          'snapshots:',
          '  zod@3.24.1: {}',
          '',
        ].join('\n'),
        'package-lock.json': JSON.stringify({
          name: 'adv-demo',
          lockfileVersion: 3,
          packages: {
            '': { name: 'adv-demo', version: '1.0.0' },
            'node_modules/zod': {
              version: '3.24.1',
              resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
              integrity: 'sha512-zod',
            },
            'node_modules/zod/node_modules/bundled-helper': {
              version: '1.0.0',
              inBundle: true,
            },
          },
        }),
      });
      const cleanRep = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(cleanRep.exitCode, 0, `Expected clean pass, got findings: ${JSON.stringify(cleanRep.findings)}`);
    } finally {
      cleanupDir(repo);
    }
  });
});

describe('Retired packages, aliases, peerDependencies, and --allow-retired', () => {
  it('flags retired packages in root, workspaces, peerDependencies, and npm: aliases, and respects --allow-retired', async () => {
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({
        name: 'mono',
        devDependencies: { tsx: '^4.19.0' },
        dependencies: { 'my-charts': 'npm:recharts@^2.12.0' },
      }),
      'packages/web/package.json': JSON.stringify({
        name: '@mono/web',
        peerDependencies: { 'framer-motion': '^11.0.0' },
      }),
    });
    try {
      const blocked = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(blocked.exitCode, 1);
      const retired = blocked.findings.filter((f) => f.code === 'retired_package_present');
      assert.deepEqual(
        retired.map((f) => f.package).sort(),
        ['framer-motion', 'recharts', 'tsx'],
      );
      assert.equal(retired.find((f) => f.package === 'recharts').alias, 'my-charts');

      const exempted = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        allowRetired: ['tsx', 'recharts', 'framer-motion'],
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(exempted.exitCode, 0);
    } finally {
      cleanupDir(repo);
    }
  });

  it('includes expanded zero-usage retired packages and blocks web-push, jszip, lodash, axios, and node-fetch', async () => {
    const expectedRetired = [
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
    ];
    assert.deepEqual([...DEFAULT_RETIRED_PACKAGES], expectedRetired);
    assert.equal(new Set(DEFAULT_RETIRED_PACKAGES).size, expectedRetired.length);

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({
        name: 'expanded-retired-check',
        dependencies: {
          'web-push': '^3.6.7',
          jszip: '^3.10.1',
          lodash: '^4.17.21',
          '@uiw/react-md-editor': '^4.0.0',
          axios: '^1.7.0',
          'node-fetch': '^3.3.2',
        },
      }),
    });
    try {
      const res = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(res.exitCode, 1);
      const retiredPkgs = res.findings
        .filter((f) => f.code === 'retired_package_present')
        .map((f) => f.package)
        .sort();
      assert.deepEqual(retiredPkgs, [
        '@uiw/react-md-editor',
        'axios',
        'jszip',
        'lodash',
        'node-fetch',
        'web-push',
      ]);
    } finally {
      cleanupDir(repo);
    }
  });
});

const TEST_FIRST_PARTY = buildFirstPartyConfig('@example/internal-core', 'example-org/internal-core');

describe('Cryptographically verified first-party @example/internal-core support', () => {
  const PINNED_SHA = '1111111111111111111111111111111111111111';
  const sri512 = (buf) => `sha512-${crypto.createHash('sha512').update(buf).digest('base64')}`;

  it('passes valid @example/internal-core vendored tarball with matching SHA-512 SRI in npm and pnpm lockfiles and skips npmjs network lookups', async () => {
    const tgzBytes = internalCoreTgz('1.1.0');
    const tgzSri = sri512(tgzBytes);

    // 1. npm package-lock.json
    const npmRepo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'npm-consumer', dependencies: { zod: '^3.24.1' } }),
      'package-lock.json': JSON.stringify({
        name: 'npm-consumer',
        lockfileVersion: 3,
        packages: {
          '': { name: 'npm-consumer', version: '1.0.0' },
          'node_modules/zod': {
            version: '3.24.1',
            resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
            integrity: sri512(Buffer.from('zod-3.24.1')),
          },
        },
      }),
    });

    // 2. pnpm pnpm-lock.yaml
    const pnpmRepo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'pnpm-consumer', dependencies: { zod: '^3.24.1' } }),
      'pnpm-lock.yaml': [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    dependencies:',
        '      zod:',
        '        specifier: ^3.24.1',
        '        version: 3.24.1',
        'packages:',
        '  zod@3.24.1:',
        `    resolution: {integrity: ${sri512(Buffer.from('zod-3.24.1'))}}`,
        'snapshots:',
        '  zod@3.24.1: {}',
        '',
      ].join('\n'),
    });

    try {
      // Add vendored @example/internal-core tarball to npm WORKTREE
      fs.mkdirSync(path.join(npmRepo, 'vendor/internal-core'), { recursive: true });
      fs.writeFileSync(path.join(npmRepo, 'vendor/internal-core/example-internal-core-1.1.0.tgz'), tgzBytes);
      writeFiles(npmRepo, {
        'package.json': JSON.stringify({
          name: 'npm-consumer',
          dependencies: {
            zod: '^3.24.1',
            '@example/internal-core': 'file:vendor/internal-core/example-internal-core-1.1.0.tgz',
          },
        }),
        'package-lock.json': JSON.stringify({
          name: 'npm-consumer',
          lockfileVersion: 3,
          packages: {
            '': { name: 'npm-consumer', version: '1.0.0' },
            'node_modules/zod': {
              version: '3.24.1',
              resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
              integrity: sri512(Buffer.from('zod-3.24.1')),
            },
            'node_modules/@example/internal-core': {
              version: '1.1.0',
              resolved: 'file:vendor/internal-core/example-internal-core-1.1.0.tgz',
              integrity: tgzSri,
            },
          },
        }),
      });

      const fetchedUrls = [];
      const failIfCalledFetch = async (url) => {
        fetchedUrls.push(String(url));
        throw new Error(`Unexpected network lookup: ${url}`);
      };

      const npmRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
          cwd: npmRepo,
          base: 'main',
          head: 'WORKTREE',
          skipNetwork: false,
          mode: 'enforce',
        },
        { fetchFn: failIfCalledFetch },
      );
      assert.equal(npmRes.exitCode, 0, `npm valid vendored internal-core failed: ${JSON.stringify(npmRes.findings)}`);
      assert.equal(npmRes.addedPackagesCount, 0);
      assert.deepEqual(fetchedUrls, [], 'Verified @example/internal-core must skip npmjs/OSV/provenance network lookups');

      // Add vendored @example/internal-core tarball to pnpm WORKTREE
      fs.mkdirSync(path.join(pnpmRepo, 'vendor/internal-core'), { recursive: true });
      fs.writeFileSync(path.join(pnpmRepo, 'vendor/internal-core/example-internal-core-1.1.0.tgz'), tgzBytes);
      writeFiles(pnpmRepo, {
        'package.json': JSON.stringify({
          name: 'pnpm-consumer',
          dependencies: {
            zod: '^3.24.1',
            '@example/internal-core': 'file:vendor/internal-core/example-internal-core-1.1.0.tgz',
          },
        }),
        'pnpm-lock.yaml': [
          "lockfileVersion: '9.0'",
          'importers:',
          '  .:',
          '    dependencies:',
          '      zod:',
          '        specifier: ^3.24.1',
          '        version: 3.24.1',
          "      '@example/internal-core':",
          '        specifier: file:vendor/internal-core/example-internal-core-1.1.0.tgz',
          '        version: file:vendor/internal-core/example-internal-core-1.1.0.tgz',
          'packages:',
          '  zod@3.24.1:',
          `    resolution: {integrity: ${sri512(Buffer.from('zod-3.24.1'))}}`,
          "  '@example/internal-core@file:vendor/internal-core/example-internal-core-1.1.0.tgz':",
          `    resolution: {integrity: ${tgzSri}, tarball: file:vendor/internal-core/example-internal-core-1.1.0.tgz}`,
          '    version: 1.1.0',
          'snapshots:',
          '  zod@3.24.1: {}',
          "  '@example/internal-core@file:vendor/internal-core/example-internal-core-1.1.0.tgz': {}",
          '',
        ].join('\n'),
      });

      const pnpmRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
          cwd: pnpmRepo,
          base: 'main',
          head: 'WORKTREE',
          skipNetwork: false,
          mode: 'enforce',
        },
        { fetchFn: failIfCalledFetch },
      );
      assert.equal(pnpmRes.exitCode, 0, `pnpm valid vendored internal-core failed: ${JSON.stringify(pnpmRes.findings)}`);
      assert.equal(pnpmRes.addedPackagesCount, 0);
      assert.deepEqual(fetchedUrls, []);
    } finally {
      cleanupDir(npmRepo);
      cleanupDir(pnpmRepo);
    }
  });

  it('fails closed on tampered tarball bytes, symlinked tarball, path traversal, and non-@example/internal-core packages', async (t) => {
    const goodBytes = internalCoreTgz('1.1.0');
    const tamperedBytes = Buffer.from('TAMPERED-internal-core-bytes-1.1.0');
    const goodSri = sri512(goodBytes);

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'sec-test', dependencies: {} }),
      'package-lock.json': JSON.stringify({
        name: 'sec-test',
        lockfileVersion: 3,
        packages: { '': { name: 'sec-test', version: '1.0.0' } },
      }),
    });

    try {
      // Case 1: Tampered tarball bytes (SHA-512 mismatch) -> FAILS CLOSED
      fs.mkdirSync(path.join(repo, 'vendor/internal-core'), { recursive: true });
      fs.writeFileSync(path.join(repo, 'vendor/internal-core/example-internal-core-1.1.0.tgz'), tamperedBytes);
      writeFiles(repo, {
        'package-lock.json': JSON.stringify({
          name: 'sec-test',
          lockfileVersion: 3,
          packages: {
            '': { name: 'sec-test', version: '1.0.0' },
            'node_modules/@example/internal-core': {
              version: '1.1.0',
              resolved: 'file:vendor/internal-core/example-internal-core-1.1.0.tgz',
              integrity: goodSri,
            },
          },
        }),
      });
      const tamperedRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(tamperedRes.exitCode, 1);
      assert.ok(
        tamperedRes.findings.some(
          (f) => f.code === 'non_registry_package_source' && f.detail.includes('first_party_tarball_integrity_mismatch'),
        ),
      );

      // Case 2: Path traversal (file:vendor/internal-core/../evil.tgz) -> FAILS CLOSED
      fs.writeFileSync(path.join(repo, 'vendor/evil.tgz'), goodBytes);
      writeFiles(repo, {
        'package-lock.json': JSON.stringify({
          name: 'sec-test',
          lockfileVersion: 3,
          packages: {
            '': { name: 'sec-test', version: '1.0.0' },
            'node_modules/@example/internal-core': {
              version: '1.1.0',
              resolved: 'file:vendor/internal-core/../evil.tgz',
              integrity: goodSri,
            },
          },
        }),
      });
      const traversalRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(traversalRes.exitCode, 1);
      assert.ok(
        traversalRes.findings.some(
          (f) => f.code === 'non_registry_package_source' && f.detail.includes('first_party_tarball_invalid_path'),
        ),
      );

      // Case 3: Another package name (@evil/pkg AND @example/other) pointing to valid vendored tarball -> FAILS CLOSED
      fs.writeFileSync(path.join(repo, 'vendor/internal-core/example-internal-core-1.1.0.tgz'), goodBytes);
      writeFiles(repo, {
        'package-lock.json': JSON.stringify({
          name: 'sec-test',
          lockfileVersion: 3,
          packages: {
            '': { name: 'sec-test', version: '1.0.0' },
            'node_modules/@evil/pkg': {
              version: '1.1.0',
              resolved: 'file:vendor/internal-core/example-internal-core-1.1.0.tgz',
              integrity: goodSri,
            },
            'node_modules/@example/other': {
              version: '1.1.0',
              resolved: 'file:vendor/internal-core/example-internal-core-1.1.0.tgz',
              integrity: goodSri,
            },
          },
        }),
      });
      const otherPkgRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(otherPkgRes.exitCode, 1);
      const nonRegPkgs = otherPkgRes.findings
        .filter((f) => f.code === 'non_registry_package_source')
        .map((f) => f.package)
        .sort();
      assert.deepEqual(nonRegPkgs, ['@evil/pkg', '@example/other']);

      // Case 4: Symlinked vendored tarball -> FAILS CLOSED
      fs.unlinkSync(path.join(repo, 'vendor/internal-core/example-internal-core-1.1.0.tgz'));
      let osSymlinkCreated = true;
      try {
        fs.symlinkSync(path.join(repo, 'vendor/evil.tgz'), path.join(repo, 'vendor/internal-core/example-internal-core-1.1.0.tgz'));
      } catch (err) {
        // Unprivileged Windows cannot create symlinks; the git-tree mode 120000 test below still covers the rejection
        if (process.platform !== 'win32' || err.code !== 'EPERM') throw err;
        osSymlinkCreated = false;
        t.diagnostic('OS symlink subtest skipped: fs.symlinkSync EPERM on win32');
      }
      if (osSymlinkCreated) {
        writeFiles(repo, {
          'package-lock.json': JSON.stringify({
            name: 'sec-test',
            lockfileVersion: 3,
            packages: {
              '': { name: 'sec-test', version: '1.0.0' },
              'node_modules/@example/internal-core': {
                version: '1.1.0',
                resolved: 'file:vendor/internal-core/example-internal-core-1.1.0.tgz',
                integrity: goodSri,
              },
            },
          }),
        });
        const symlinkRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
          cwd: repo,
          base: 'main',
          head: 'WORKTREE',
          skipNetwork: true,
          mode: 'enforce',
        });
        assert.equal(symlinkRes.exitCode, 1);
        assert.ok(
          symlinkRes.findings.some(
            (f) => f.code === 'non_registry_package_source' && f.detail.includes('first_party_tarball_symlink_rejected'),
          ),
        );
      }
    } finally {
      cleanupDir(repo);
    }
  });

  it('accepts exact 40-char commit SHA on example-org/internal-core (npm & pnpm) and rejects mutable #main or other repos', async () => {
    const npmRepo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'git-npm', dependencies: {} }),
      'package-lock.json': JSON.stringify({
        name: 'git-npm',
        lockfileVersion: 3,
        packages: { '': { name: 'git-npm', version: '1.0.0' } },
      }),
    });

    const pnpmRepo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'git-pnpm', dependencies: {} }),
      'pnpm-lock.yaml': [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .: {}',
        'packages: {}',
        'snapshots: {}',
        '',
      ].join('\n'),
    });

    try {
      // Valid npm pinned commit (github: and git+ssh:)
      for (const pinnedUrl of [
        `github:example-org/internal-core#${PINNED_SHA}`,
        `git+ssh://git@github.com/example-org/internal-core.git#${PINNED_SHA}`,
      ]) {
        writeFiles(npmRepo, {
          'package-lock.json': JSON.stringify({
            name: 'git-npm',
            lockfileVersion: 3,
            packages: {
              '': { name: 'git-npm', version: '1.0.0' },
              'node_modules/@example/internal-core': {
                version: '1.0.1',
                resolved: pinnedUrl,
              },
            },
          }),
        });
        const okRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY, cwd: npmRepo, base: 'main', head: 'WORKTREE', skipNetwork: false, mode: 'enforce' },
          { fetchFn: async (u) => { throw new Error(`Unexpected fetch: ${u}`); } },
        );
        assert.equal(okRes.exitCode, 0, `Expected pass for ${pinnedUrl}: ${JSON.stringify(okRes.findings)}`);
        assert.equal(okRes.addedPackagesCount, 0);
      }

      // Mutable #main tag in npm -> FAILS CLOSED
      writeFiles(npmRepo, {
        'package-lock.json': JSON.stringify({
          name: 'git-npm',
          lockfileVersion: 3,
          packages: {
            '': { name: 'git-npm', version: '1.0.0' },
            'node_modules/@example/internal-core': {
              version: '1.0.1',
              resolved: 'github:example-org/internal-core#main',
            },
          },
        }),
      });
      const mainTagRes = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
        cwd: npmRepo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(mainTagRes.exitCode, 1);
      assert.ok(mainTagRes.findings.some((f) => f.code === 'non_registry_package_source' && f.package === '@example/internal-core'));

      // Valid pnpm git resolution (matching pinned git specifier format)
      writeFiles(pnpmRepo, {
        'pnpm-lock.yaml': [
          "lockfileVersion: '9.0'",
          'importers:',
          '  .:',
          '    dependencies:',
          "      '@example/internal-core':",
          `        specifier: github:example-org/internal-core#${PINNED_SHA}`,
          `        version: git+https://github.com/example-org/internal-core.git#${PINNED_SHA}`,
          'packages:',
          `  '@example/internal-core@git+https://github.com/example-org/internal-core.git#${PINNED_SHA}':`,
          `    resolution: {commit: ${PINNED_SHA}, repo: https://github.com/example-org/internal-core.git, type: git}`,
          '    version: 1.0.1',
          'snapshots:',
          `  '@example/internal-core@git+https://github.com/example-org/internal-core.git#${PINNED_SHA}': {}`,
          '',
        ].join('\n'),
      });
      const pnpmGitOk = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY, cwd: pnpmRepo, base: 'main', head: 'WORKTREE', skipNetwork: false, mode: 'enforce' },
        { fetchFn: async (u) => { throw new Error(`Unexpected fetch: ${u}`); } },
      );
      assert.equal(pnpmGitOk.exitCode, 0, `Expected pnpm git pass: ${JSON.stringify(pnpmGitOk.findings)}`);

      // Valid pnpm codeload tarball pinned to 40-char SHA
      writeFiles(pnpmRepo, {
        'pnpm-lock.yaml': [
          "lockfileVersion: '9.0'",
          'importers:',
          '  .:',
          '    dependencies:',
          "      '@example/internal-core':",
          `        specifier: github:example-org/internal-core#${PINNED_SHA}`,
          `        version: https://codeload.github.com/example-org/internal-core/tar.gz/${PINNED_SHA}`,
          'packages:',
          `  '@example/internal-core@https://codeload.github.com/example-org/internal-core/tar.gz/${PINNED_SHA}':`,
          `    resolution: {tarball: https://codeload.github.com/example-org/internal-core/tar.gz/${PINNED_SHA}}`,
          '    version: 1.0.1',
          'snapshots:',
          `  '@example/internal-core@https://codeload.github.com/example-org/internal-core/tar.gz/${PINNED_SHA}': {}`,
          '',
        ].join('\n'),
      });
      const pnpmCodeloadOk = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY, cwd: pnpmRepo, base: 'main', head: 'WORKTREE', skipNetwork: false, mode: 'enforce' },
        { fetchFn: async (u) => { throw new Error(`Unexpected fetch: ${u}`); } },
      );
      assert.equal(pnpmCodeloadOk.exitCode, 0, `Expected pnpm codeload pass: ${JSON.stringify(pnpmCodeloadOk.findings)}`);

      // Mutable #main or different repo in pnpm -> FAILS CLOSED
      writeFiles(pnpmRepo, {
        'pnpm-lock.yaml': [
          "lockfileVersion: '9.0'",
          'importers:',
          '  .:',
          '    dependencies:',
          "      '@example/internal-core':",
          '        specifier: github:example-org/internal-core#main',
          '        version: git+https://github.com/example-org/internal-core.git#main',
          'packages:',
          "  '@example/internal-core@git+https://github.com/example-org/internal-core.git#main':",
          '    resolution: {commit: main, repo: https://github.com/example-org/internal-core.git, type: git}',
          '    version: 1.0.1',
          'snapshots:',
          "  '@example/internal-core@git+https://github.com/example-org/internal-core.git#main': {}",
          '',
        ].join('\n'),
      });
      const pnpmMainFail = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY,
        cwd: pnpmRepo,
        base: 'main',
        head: 'WORKTREE',
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(pnpmMainFail.exitCode, 1);
      assert.ok(pnpmMainFail.findings.some((f) => f.code === 'non_registry_package_source'));

      assert.equal(TEST_FIRST_PARTY.pkg, '@example/internal-core');
      assert.equal(typeof verifyFirstPartyNpm, 'function');
      assert.equal(typeof verifyFirstPartyPnpm, 'function');
    } finally {
      cleanupDir(npmRepo);
      cleanupDir(pnpmRepo);
    }
  });

  it('rejects a git-tree symlink (mode 120000) at the vendored tarball path on every platform', async () => {
    const tgz = internalCoreTgz('1.1.0');
    const tarballPath = 'vendor/internal-core/example-internal-core-1.1.0.tgz';
    const lock = (pkgs) =>
      JSON.stringify({ name: 'tree-link', lockfileVersion: 3, packages: { '': { name: 'tree-link', version: '1.0.0' }, ...pkgs } });
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'tree-link' }),
      'package-lock.json': lock({}),
    });
    try {
      gitIn(repo, ['checkout', '-q', '-b', 'feature']);
      writeFiles(repo, {
        'link-target.txt': '../evil.tgz',
        'package-lock.json': lock({
          'node_modules/@example/internal-core': { version: '1.1.0', resolved: `file:${tarballPath}`, integrity: sri512(tgz) },
        }),
      });
      const blob = gitIn(repo, ['hash-object', '-w', 'link-target.txt']).trim();
      gitIn(repo, ['add', 'package-lock.json']);
      gitIn(repo, ['update-index', '--add', '--cacheinfo', `120000,${blob},${tarballPath}`]);
      gitIn(repo, ['commit', '-q', '-m', 'symlinked tarball']);
      const res = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY, cwd: repo, base: 'main', head: 'feature', skipNetwork: true, mode: 'enforce' });
      assert.equal(res.exitCode, 1);
      assert.ok(res.findings.some((f) => f.detail?.includes('first_party_tarball_symlink_rejected')), JSON.stringify(res.findings));
    } finally {
      cleanupDir(repo);
    }
  });

  it('blocks an evil tarball whose SHA-512 SRI matches but whose package.json adds a postinstall (npm & pnpm)', async () => {
    const evil = internalCoreTgz('1.1.0', { manifestExtra: { scripts: { postinstall: 'node dist/index.cjs' } } });
    const rel = 'vendor/internal-core/example-internal-core-1.1.0.tgz';
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'evil-consumer' }),
      'package-lock.json': JSON.stringify({
        name: 'evil-consumer',
        lockfileVersion: 3,
        packages: { '': { name: 'evil-consumer', version: '1.0.0' } },
      }),
    });
    const snapshot = {
      files: [rel],
      symlinks: new Set(),
      readFileBuffer: () => ({ buffer: evil, error: null }),
    };
    try {
      fs.mkdirSync(path.join(repo, 'vendor/internal-core'), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), evil);
      writeFiles(repo, {
        'package-lock.json': JSON.stringify({
          name: 'evil-consumer',
          lockfileVersion: 3,
          packages: {
            '': { name: 'evil-consumer', version: '1.0.0' },
            'node_modules/@example/internal-core': { version: '1.1.0', resolved: `file:${rel}`, integrity: sri512(evil) },
          },
        }),
      });
      const res = await runAdmissionGate({ firstParty: TEST_FIRST_PARTY, cwd: repo, base: 'main', head: 'WORKTREE', skipNetwork: true, mode: 'enforce' });
      assert.equal(res.exitCode, 1);
      assert.ok(
        res.findings.some((f) => f.detail?.includes('package_json_forbidden_lifecycle_scripts:postinstall')),
        JSON.stringify(res.findings),
      );

      const pnpm = verifyFirstPartyPnpm({
        firstParty: TEST_FIRST_PARTY,
        name: '@example/internal-core',
        version: `file:${rel}`,
        metaVersion: '1.1.0',
        resolution: { tarball: `file:${rel}`, integrity: sri512(evil) },
        snapshot,
      });
      assert.equal(pnpm.ok, false);
      assert.match(pnpm.reason, /forbidden_lifecycle_scripts:postinstall/);
    } finally {
      cleanupDir(repo);
    }
  });

  it('verifies tar structure and package.json identity of the vendored tarball', () => {
    const V = '1.1.0';
    const manifest = tarEntry('package/package.json', internalCoreManifest(V));
    const dist = tarEntry('package/dist/index.cjs', 'x');
    const reject = (tgz, pattern, label) => {
      const res = verifyFirstPartyTarballContents(tgz, V, TEST_FIRST_PARTY.pkg);
      assert.equal(res.ok, false, `${label} must be rejected`);
      assert.match(res.reason, pattern, label);
    };

    // Accepted shapes: regular '0' and '\0' files, dist directories, empty dependency maps
    assert.deepEqual(verifyFirstPartyTarballContents(internalCoreTgz(V), V, TEST_FIRST_PARTY.pkg), { ok: true, reason: null });
    assert.equal(
      verifyFirstPartyTarballContents(
        packTgz([
          tarEntry('package/dist/', '', { type: '5' }),
          tarEntry('package/dist/a.js', 'x', { type: '\0' }),
          tarEntry('a.js', 'x', { prefix: 'package/dist/chunks' }),
          tarEntry('package/package.json', internalCoreManifest(V, { dependencies: {}, optionalDependencies: {} })),
        ]),
        V,
        TEST_FIRST_PARTY.pkg,
      ).ok,
      true,
    );

    // Entry types: hardlink, symlink, char/block/fifo, PAX (x, g), GNU longname/longlink
    for (const type of ['1', '2', '3', '4', '6', '7', 'x', 'g', 'L', 'K', 'S']) {
      reject(packTgz([manifest, tarEntry('package/dist/l', '', { type })]), /tar_forbidden_entry_type/, `type ${type}`);
    }
    // Paths
    for (const p of [
      '/package/dist/x',
      '/etc/passwd',
      'package/../evil.js',
      'package/dist/../../evil.js',
      'package/dist/./x',
      'package/dist//x',
      'package/dist/..',
      'package/dist/a\\..\\b',
      'package/binding.gyp',
      'package/.npmrc',
      'package/distx/a.js',
      'other/package.json',
      'package/dist/node_modules/evil/index.js',
    ]) {
      reject(packTgz([manifest, tarEntry(p, 'x')]), /tar_forbidden_path/, `path ${p}`);
    }
    reject(packTgz([manifest, tarEntry('dist/x', 'x', { prefix: 'package/..' })]), /tar_forbidden_path/, 'prefix traversal');
    reject(packTgz([manifest, tarEntry('package/dist/a\0evil', 'x')]), /tar_invalid_entry_name/, 'embedded NUL');
    reject(packTgz([manifest, tarEntry('package/dist/a', 'x', { linkname: 'b' })]), /tar_unexpected_linkname/, 'linkname');

    // Structure
    reject(packTgz([manifest, tarEntry('package/dist/a', 'x', { magic: 'ustar  \0' })]), /tar_not_posix_ustar/, 'GNU magic');
    reject(packTgz([manifest, tarEntry('package/dist/a', 'x', { badChecksum: true })]), /tar_bad_header_checksum/, 'checksum');
    reject(packTgz([dist, manifest, manifest]), /tar_duplicate_entry/, 'duplicate package.json');
    reject(packTgz([manifest, dist, tarEntry('package/dist/INDEX.cjs', 'y')]), /tar_duplicate_entry/, 'case-fold duplicate');
    reject(packTgz([manifest], { trailer: Buffer.alloc(0) }), /tar_missing_end_of_archive/, 'no end marker');
    reject(
      packTgz([manifest], { trailer: Buffer.concat([Buffer.alloc(1024), tarEntry('package/dist/hidden', 'x'), Buffer.alloc(1024)]) }),
      /tar_data_after_end/,
      'hidden trailing entry',
    );
    reject(gzipSync(Buffer.concat([manifest, dist]).subarray(0, 700)), /tar_truncated/, 'truncated');
    reject(Buffer.from('not gzip'), /gunzip_failed/, 'not gzip');
    reject(gzipSync(Buffer.alloc(11 * 1024 * 1024)), /unpacked_size_limit_exceeded/, 'gzip bomb');

    // Manifest
    const withManifest = (text) => packTgz([dist, tarEntry('package/package.json', text)]);
    reject(packTgz([dist]), /package_json_missing/, 'missing manifest');
    reject(withManifest('{nope'), /package_json_invalid/, 'invalid JSON');
    reject(withManifest('[]'), /package_json_not_object/, 'array manifest');
    reject(withManifest(internalCoreManifest(V, { name: '@example/other' })), /name_mismatch/, 'name');
    reject(withManifest(internalCoreManifest('9.9.9')), /version_mismatch/, 'version');
    reject(withManifest(internalCoreManifest(V, { dependencies: { evil: '1.0.0' } })), /forbidden_dependencies/, 'deps');
    reject(withManifest(internalCoreManifest(V, { dependencies: ['evil'] })), /forbidden_dependencies/, 'array deps');
    reject(withManifest(internalCoreManifest(V, { optionalDependencies: { evil: '1' } })), /forbidden_optionalDependencies/, 'optional deps');
    reject(withManifest(internalCoreManifest(V, { peerDependencies: { evil: '1' } })), /forbidden_peerDependencies/, 'peer deps');
    reject(withManifest(internalCoreManifest(V, { bundleDependencies: true })), /forbidden_bundleDependencies/, 'bundled deps');
    for (const script of [
      'preinstall', 'install', 'postinstall', 'preuninstall', 'uninstall', 'postuninstall',
      'preprepare', 'prepare', 'postprepare', 'prepack', 'postpack',
    ]) {
      reject(withManifest(internalCoreManifest(V, { scripts: { [script]: '' } })), /forbidden_lifecycle_scripts/, `script ${script}`);
    }
  });

  it('fires commit mismatch for ssh://, git@, github.com/ and unrecognized version refs, and requires a pnpm Form A version', () => {
    const OTHER = '0'.repeat(40);
    const resolved = `git+ssh://git@github.com/example-org/internal-core.git#${PINNED_SHA}`;
    for (const version of [
      `ssh://git@github.com/example-org/internal-core.git#${OTHER}`,
      `git@github.com:example-org/internal-core.git#${OTHER}`,
      `github.com/example-org/internal-core/${OTHER}`,
      `example-org/internal-core#${OTHER}`,
    ]) {
      const npm = verifyFirstPartyNpm({
        firstParty: TEST_FIRST_PARTY, derivedName: '@example/internal-core', version, resolved });
      assert.equal(npm.ok, false, `npm ${version}`);
      assert.match(npm.reason, /commit_mismatch/);
      for (const resolution of [
        { type: 'git', repo: 'https://github.com/example-org/internal-core.git', commit: PINNED_SHA },
        { tarball: `https://codeload.github.com/example-org/internal-core/tar.gz/${PINNED_SHA}` },
      ]) {
        const pnpm = verifyFirstPartyPnpm({
        firstParty: TEST_FIRST_PARTY, name: '@example/internal-core', version, resolution });
        assert.equal(pnpm.ok, false, `pnpm ${version}`);
        assert.match(pnpm.reason, /commit_mismatch/);
      }
    }
    assert.equal(verifyFirstPartyNpm({
        firstParty: TEST_FIRST_PARTY, derivedName: '@example/internal-core', version: '1.0.1', resolved }).ok, true);

    const tgz = internalCoreTgz('1.1.0');
    const rel = 'vendor/internal-core/example-internal-core-1.1.0.tgz';
    const formA = (version) =>
      verifyFirstPartyPnpm({
        firstParty: TEST_FIRST_PARTY,
        name: '@example/internal-core',
        version,
        resolution: { tarball: `file:${rel}`, integrity: sri512(tgz) },
        snapshot: { files: [rel], symlinks: new Set(), readFileBuffer: () => ({ buffer: tgz, error: null }) },
      });
    for (const bad of ['', '1.0.0']) {
      assert.equal(formA(bad).ok, false);
      assert.match(formA(bad).reason, /first_party_tarball_version_mismatch/);
    }
    assert.equal(formA('1.1.0').ok, true);
    assert.equal(formA(`file:${rel}`).ok, true);
  });

  it('fails closed by default when firstParty is not configured and rejects invalid config pairs', () => {
    assert.equal(buildFirstPartyConfig('', ''), null);
    assert.throws(() => buildFirstPartyConfig('@example/internal-core', ''), /must be provided together/);
    assert.throws(() => buildFirstPartyConfig('', 'example-org/internal-core'), /must be provided together/);
    assert.throws(() => buildFirstPartyConfig('../bad', 'example-org/internal-core'), /Invalid --first-party-pkg/);
    assert.throws(() => buildFirstPartyConfig('@example/internal-core', 'not-a-repo'), /Invalid --first-party-repo/);
    assert.throws(() => buildFirstPartyConfig('@example/internal-core', 'org/repo/extra'), /Invalid --first-party-repo/);
    const resNpm = verifyFirstPartyNpm({
      derivedName: '@example/internal-core',
      version: '1.1.0',
      resolved: `github:example-org/internal-core#${'a'.repeat(40)}`,
    });
    assert.equal(resNpm.matched, false);
    const resPnpm = verifyFirstPartyPnpm({
      name: '@example/internal-core',
      version: '1.1.0',
      resolution: { type: 'git', repo: 'https://github.com/example-org/internal-core.git', commit: 'a'.repeat(40) },
    });
    assert.equal(resPnpm.matched, false);
    const wfPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '.github/workflows/reusable-deps-admission-gate.yml');
    const wfText = fs.readFileSync(wfPath, 'utf8');
    const inputsBlockMatch = wfText.match(/^    inputs:\r?\n([\s\S]*?)^    secrets:/m);
    assert.ok(inputsBlockMatch, 'reusable workflow must declare inputs block');
    const declared = new Set([...inputsBlockMatch[1].matchAll(/^      ([A-Za-z0-9_-]+):/gm)].map((m) => m[1]));
    const referenced = new Set([...wfText.matchAll(/\binputs\.([A-Za-z0-9_-]+)/g)].map((m) => m[1]));
    for (const ref of referenced) {
      assert.ok(declared.has(ref), `reusable workflow references undeclared input: ${ref}`);
    }
    assert.ok(declared.has('first_party_pkg'));
    assert.ok(declared.has('first_party_repo'));
  });
});

describe('Whole-segment path matching, budget decoupling, and unknown --repo', () => {
  it('matches whole segments only (never skips apps/latest/ or apps/contest/) and decouples budget from security checks', async () => {
    assert.equal(isIgnoredPath('apps/latest/package.json'), false);
    assert.equal(isIgnoredPath('apps/contest/package.json'), false);
    assert.equal(isIgnoredPath('tests/fixtures/package.json'), true);
    assert.equal(isIgnoredPath('packages/a/__tests__/package.json'), true);
    assert.equal(isIgnoredPath('docs/agent-runs/run1/package.json'), true);
    assert.equal(isIsolatedToolPath('tools/helper/package.json'), true);
    assert.equal(isIsolatedToolPath('tools-ui/package.json'), false);

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'demo', dependencies: { zod: '^3.24.0' } }),
      'apps/latest/package.json': JSON.stringify({ name: '@demo/latest', dependencies: { clsx: '^2.1.1' } }),
      'apps/contest/package.json': JSON.stringify({ name: '@demo/contest', devDependencies: { vitest: '^3.0.0' } }),
      'package-lock.json': JSON.stringify({
        name: 'demo',
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo', version: '1.0.0' },
          'node_modules/zod': { version: '3.24.1' },
          'node_modules/clsx': { version: '2.1.1' },
          'node_modules/vitest': { version: '3.0.0' },
          'node_modules/tinybench': { version: '2.9.0' },
        },
      }),
      'tools/helper/package.json': JSON.stringify({ name: 'helper', dependencies: { chalk: '^5.0.0' } }),
      'tests/fixtures/package.json': JSON.stringify({ name: 'fixture', dependencies: { picocolors: '^1.1.0' } }),
    });

    const budgetPath = path.join(repo, 'dep-budget-baseline.json');
    fs.writeFileSync(
      budgetPath,
      JSON.stringify({ repos: { 'demo-repo': { ceiling_direct: 3, ceiling_lockfile: 4 } } }),
      'utf8',
    );

    try {
      const passReport = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        repo: 'demo-repo',
        budgetFile: budgetPath,
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(passReport.exitCode, 0);
      assert.equal(passReport.checks.budget.direct, 3);
      assert.equal(passReport.checks.budget.lockfile, 4);

      const unknownRepo = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        repo: 'nonexistent-repo',
        budgetFile: budgetPath,
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(unknownRepo.exitCode, 1);
      assert.ok(unknownRepo.findings.some((f) => f.code === 'budget_repo_not_found'));

      writeFiles(repo, {
        'tools/helper/package.json': JSON.stringify({
          name: 'helper',
          dependencies: { chalk: '^5.0.0', tsx: '^4.19.0' },
        }),
        'tools/helper/package-lock.json': JSON.stringify({
          name: 'helper',
          lockfileVersion: 3,
          packages: {
            '': { name: 'helper', version: '1.0.0' },
            'node_modules/evil-tool': { version: '1.0.0', hasInstallScript: true },
          },
        }),
      });
      const secReport = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        repo: 'demo-repo',
        budgetFile: budgetPath,
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(secReport.exitCode, 1);
      assert.equal(secReport.checks.budget.status, 'PASS');
      assert.ok(secReport.findings.some((f) => f.code === 'retired_package_present' && f.file === 'tools/helper/package.json'));
      assert.ok(secReport.findings.some((f) => f.code === 'new_has_install_script' && f.file === 'tools/helper/package-lock.json'));
    } finally {
      cleanupDir(repo);
    }
  });
});

describe('48h soak gate & OSV vulnerability gate (mocked network, retries, pagination)', () => {
  it('flags fresh packages (<48h), passes mature packages (>=48h), and retries transient 503 once', async () => {
    const nowMs = Date.parse('2026-12-22T12:00:00Z');
    const freshIso = '2026-12-22T00:00:00Z';
    const matureIso = '2026-12-19T00:00:00Z';
    let matureAttempts = 0;

    const mockFetch = async (url) => {
      if (url.endsWith('/fresh-pkg')) {
        return { ok: true, status: 200, json: async () => ({ time: { '1.0.0': freshIso } }) };
      }
      if (url.endsWith('/%40scope%2Fmature-pkg')) {
        matureAttempts += 1;
        if (matureAttempts === 1) return { ok: false, status: 503, json: async () => ({}) };
        return { ok: true, status: 200, json: async () => ({ time: { '2.3.4': matureIso } }) };
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const res = await checkSoakGate(
      [
        { name: 'fresh-pkg', version: '1.0.0' },
        { name: '@scope/mature-pkg', version: '2.3.4' },
      ],
      { minAgeHours: 48, nowMs, fetchFn: mockFetch, retryDelayMs: 0, mode: 'enforce' },
    );

    assert.equal(matureAttempts, 2);
    assert.equal(res.checkedCount, 2);
    assert.equal(res.networkWarnings.length, 0);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].code, 'package_too_fresh');
  });

  it('handles soak network failures: warning in observe, fail-closed error in enforce', async () => {
    const failingFetch = async () => ({ ok: false, status: 503, json: async () => ({}) });

    const obs = await checkSoakGate([{ name: 'down-pkg', version: '1.0.0' }], {
      fetchFn: failingFetch,
      retryDelayMs: 0,
      mode: 'observe',
    });
    assert.equal(obs.networkWarnings.length, 1);
    assert.equal(obs.findings[0].severity, 'warning');

    const enf = await checkSoakGate([{ name: 'down-pkg', version: '1.0.0' }], {
      fetchFn: failingFetch,
      retryDelayMs: 0,
      mode: 'enforce',
    });
    assert.equal(enf.networkWarnings.length, 1);
    assert.equal(enf.findings[0].severity, 'error');
  });

  it('follows OSV next_page_token across pages and fails closed if pagination is truncated', async () => {
    let callCount = 0;
    const pagedFetch = async (url, init) => {
      assert.equal(url, 'https://api.osv.dev/v1/querybatch');
      callCount += 1;
      const body = JSON.parse(init.body);
      if (callCount === 1) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            results: [{ vulns: [{ id: 'GHSA-1111-2222-3333' }], next_page_token: 'page-2-tok' }, {}],
          }),
        };
      }
      assert.equal(body.queries[0].page_token, 'page-2-tok');
      return {
        ok: true,
        status: 200,
        json: async () => ({ results: [{ vulns: [{ id: 'CVE-2026-99999' }] }] }),
      };
    };

    const res = await checkOsvGate(
      [
        { name: 'vuln-pkg', version: '1.2.3' },
        { name: 'clean-pkg', version: '4.5.6' },
      ],
      { fetchFn: pagedFetch, retryDelayMs: 0, mode: 'enforce' },
    );

    assert.equal(callCount, 2);
    assert.equal(res.findings.length, 1);
    assert.deepEqual(res.findings[0].vulns, ['CVE-2026-99999', 'GHSA-1111-2222-3333']);

    const endlessFetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        results: [{ vulns: [{ id: 'GHSA-xxxx-yyyy-zzzz' }], next_page_token: 'forever' }],
      }),
    });
    const trunc = await checkOsvGate([{ name: 'loop-pkg', version: '1.0.0' }], {
      fetchFn: endlessFetch,
      maxPages: 2,
      retryDelayMs: 0,
      mode: 'enforce',
    });
    assert.equal(trunc.networkWarnings[0].reason, 'osv_pagination_truncated');
    assert.ok(trunc.findings.some((f) => f.code === 'osv_pagination_truncated' && f.severity === 'error'));
  });
});

describe('Subdirectory --cwd, log sanitization, CLI exit codes, and reusable workflow contract & base resolution', () => {
  it('supports running with --cwd in a repository subdirectory via git --show-prefix', async () => {
    const repo = createTempGitRepo({
      'README.md': '# mono\n',
      'apps/web/package.json': JSON.stringify({ name: 'web', dependencies: { zod: '^3.24.0' } }),
      'apps/web/package-lock.json': JSON.stringify({
        name: 'web',
        lockfileVersion: 3,
        packages: {
          '': { name: 'web', version: '1.0.0' },
          'node_modules/zod': {
            version: '3.24.1',
            resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
            integrity: 'sha512-zod',
          },
        },
      }),
    });
    try {
      writeFiles(repo, {
        'apps/web/package-lock.json': JSON.stringify({
          name: 'web',
          lockfileVersion: 3,
          packages: {
            '': { name: 'web', version: '1.0.0' },
            'node_modules/zod': {
              version: '3.24.1',
              resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.1.tgz',
              integrity: 'sha512-zod',
            },
            'node_modules/new-script-pkg': {
              version: '1.0.0',
              hasInstallScript: true,
              resolved: 'https://registry.npmjs.org/new-script-pkg/-/new-script-pkg-1.0.0.tgz',
              integrity: 'sha512-new',
            },
          },
        }),
      });
      gitIn(repo, ['add', '-A']);
      gitIn(repo, ['commit', '-m', 'add script pkg in subdir']);

      const report = await runAdmissionGate({
        cwd: path.join(repo, 'apps', 'web'),
        base: 'HEAD~1',
        head: 'HEAD',
        skipNetwork: true,
        mode: 'enforce',
      });

      assert.equal(report.exitCode, 1);
      assert.equal(report.checks.budget.direct, 1);
      assert.ok(report.findings.some((f) => f.code === 'new_has_install_script' && f.package === 'new-script-pkg'));
      assert.equal(report.findings.some((f) => f.code === 'head_parse_error'), false);
    } finally {
      cleanupDir(repo);
    }
  });

  it('sanitizes CR/LF and ANSI control characters from untrusted specs in human and Markdown outputs', () => {
    const clean = sanitizeText('pkg\r\n::error::injected\x1b[31mred\x1b[0m');
    assert.equal(clean.includes('\n'), false);
    assert.equal(clean.includes('\r'), false);
    assert.equal(clean.includes('\x1b'), false);

    const fakeReport = {
      repo: 'demo\n[OBSERVE] fake',
      base: 'main',
      head: 'WORKTREE',
      mode: 'observe',
      skipNetwork: true,
      addedPackagesCount: 0,
      checks: {
        budget: { status: 'PASS', direct: 1, ceilingDirect: 5, lockfile: 1, ceilingLockfile: 5 },
        lockfile_integrity: { status: 'PASS' },
        install_scripts: { status: 'PASS' },
        retired_packages: { status: 'FAIL', activeRetired: ['tsx'] },
        soak_gate: { status: 'SKIPPED', minAgeHours: 48, checkedPackages: 0 },
        osv_gate: { status: 'SKIPPED', checkedPackages: 0 },
      },
      findings: [
        {
          severity: 'error',
          check: 'retired_packages',
          code: 'retired_package_present',
          detail: 'Retired "tsx" (^1.0.0\n::add-mask::secret|col)',
        },
      ],
      findingsCount: 1,
      errorCount: 1,
      warningCount: 0,
      network_warnings: [],
      blocked: false,
      exitCode: 0,
    };

    assert.equal(formatHumanOutput(fakeReport).includes('\n::add-mask::'), false);
    const md = formatMarkdownSummary(fakeReport);
    assert.equal(md.includes('\n::add-mask::'), false);
    assert.ok(md.includes('\\|col'));
  });

  it('exits 0 in --mode observe and exits 1 in --mode enforce on violations, writing Markdown summary', () => {
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'cli-demo', dependencies: { zod: '^3.24.0' } }),
      'package-lock.json': JSON.stringify({
        name: 'cli-demo',
        lockfileVersion: 3,
        packages: {
          '': { name: 'cli-demo', version: '1.0.0' },
          'node_modules/zod': { version: '3.24.1' },
        },
      }),
    });
    const summaryFile = path.join(repo, 'step-summary.md');

    try {
      writeFiles(repo, {
        'package.json': JSON.stringify({ name: 'cli-demo', dependencies: { zod: '^3.24.0', tsx: '^4.19.0' } }),
      });

      const obs = spawnSync(
        process.execPath,
        [CLI_PATH, '--cwd', repo, '--base', 'main', '--head', 'WORKTREE', '--max-direct', '1', '--skip-network', '--mode', 'observe'],
        { encoding: 'utf8', env: { ...process.env, GITHUB_STEP_SUMMARY: summaryFile } },
      );
      assert.equal(obs.status, 0, `observe stderr: ${obs.stderr}`);
      assert.match(obs.stdout, /\[OBSERVE\] \d+ finding\(s\) recorded \(non-blocking\)/);

      const md = fs.readFileSync(summaryFile, 'utf8');
      assert.match(md, /## Dependency Admission Gate \(`observe`\)/);
      assert.match(md, /\| Budget Ceiling \| `FAIL` \|/);
      assert.match(md, /\| Lockfile Integrity \| `PASS` \|/);

      const enf = spawnSync(
        process.execPath,
        [CLI_PATH, '--cwd', repo, '--base', 'main', '--head', 'WORKTREE', '--max-direct', '1', '--skip-network', '--mode', 'enforce', '--json'],
        { encoding: 'utf8', env: { ...process.env, GITHUB_STEP_SUMMARY: '' } },
      );
      assert.equal(enf.status, 1, `enforce stderr: ${enf.stderr}`);
      const parsed = JSON.parse(enf.stdout);
      assert.equal(parsed.blocked, true);
      assert.equal(parsed.errorCount, 2);
    } finally {
      cleanupDir(repo);
    }
  });

  it('rejects invalid CLI options with exit code 2', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, '--mode', 'bogus'], { encoding: 'utf8' });
    assert.equal(res.status, 2);
    assert.match(res.stderr, /Invalid --mode/);

    assert.throws(() => parseCliArgs(['--max-direct', '']), /Invalid --max-direct/);
    assert.throws(() => parseCliArgs(['--min-age-hours', '-5']), /Invalid --min-age-hours/);
  });

  it('reusable workflow requires 40-hex tooling_ref (never github.workflow_sha or main), validates it, and avoids ${{ }} in run blocks', () => {
    const yml = fs.readFileSync(WORKFLOW_PATH, 'utf8');
    assert.match(yml, /^permissions:\s*\n\s+contents:\s*read\b/m);
    assert.match(yml, /actions\/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1/);
    assert.match(yml, /actions\/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1/);
    assert.match(yml, /node-version:\s*"24\.22\.2"/);
    // B1: tooling_ref must be required: true, validated against ^[0-9a-f]{40}$, and passed to ref: ${{ inputs.tooling_ref }}
    assert.match(yml, /tooling_ref:\s*\n(?:[^\n]*\n){1,4}\s+required:\s*true/);
    assert.match(yml, /ref:\s*\$\{\{\s*inputs\.tooling_ref\s*\}\}/);
    assert.match(yml, /\^\[0-9a-f\]\{40\}\$/);
    assert.equal(yml.includes('github.workflow_sha'), false, 'Must NOT use github.workflow_sha (caller SHA, not tooling SHA)');
    assert.equal(/^\s+ref:\s*main\s*$/m.test(yml), false, 'Must NOT pin tooling checkout to mutable main');
    assert.match(yml, /token:\s*\$\{\{\s*secrets\.fleet_deps_token\s*\|\|\s*github\.token\s*\}\}/);
    assert.equal(yml.includes('BASE_REF="HEAD"'), false, 'Must never fall back to HEAD self-compare');

    const runBlocks = [...yml.matchAll(/run:\s*\|\n([\s\S]*?)(?=\n\s+-\s+name:|\s*$)/g)].map((m) => m[1]);
    assert.ok(runBlocks.length >= 2);
    for (const block of runBlocks) {
      assert.equal(block.includes('${{'), false, 'Shell script must not interpolate ${{ }} directly');
    }
  });

  it('workflow base-resolution shell logic resolves HEAD^1 on pull_request merge commits, BEFORE_SHA on push merge commits, merge-base on workflow_dispatch, and refuses HEAD self-compare', () => {
    const yml = fs.readFileSync(WORKFLOW_PATH, 'utf8');
    const startMarker = '# BEGIN_BASE_RESOLUTION';
    const endMarker = '# END_BASE_RESOLUTION';
    const sIdx = yml.indexOf(startMarker);
    const eIdx = yml.indexOf(endMarker);
    assert.ok(sIdx > 0 && eIdx > sIdx, 'Expected base resolution markers in workflow');
    const baseBlock = yml
      .slice(sIdx, eIdx + endMarker.length)
      .split(/\r?\n/)
      .map((ln) => ln.replace(/^          /, ''))
      .join('\n');

    const harness = [
      'set -euo pipefail',
      'DEFAULT_REF="origin/main"',
      'HEAD_SHA="$(git -C "$TARGET_DIR" rev-parse HEAD)"',
      'BASE_REF=""',
      'resolve_distinct_commit() {',
      '  local candidate="$1"',
      '  [ -n "$candidate" ] || return 1',
      '  local resolved',
      '  resolved="$(git -C "$TARGET_DIR" rev-parse --verify --quiet "${candidate}^{commit}" 2>/dev/null)" || return 1',
      '  [ "$resolved" != "$HEAD_SHA" ] || return 1',
      '  printf "%s" "$resolved"',
      '}',
      baseBlock,
      'printf "%s\\n" "$BASE_REF"',
    ].join('\n');

    const bashExe = findNativeBash();
    const repo = createTempGitRepo({ 'a.txt': 'c1\n' });
    try {
      const c1 = gitIn(repo, ['rev-parse', 'HEAD']).trim();
      writeFiles(repo, { 'a.txt': 'c2\n' });
      gitIn(repo, ['add', '-A']);
      gitIn(repo, ['commit', '-m', 'c2 on main']);
      const c2 = gitIn(repo, ['rev-parse', 'HEAD']).trim();

      // Create feature branch off c1, add commit, then merge into main (HEAD is a merge commit with HEAD^1 = c2)
      gitIn(repo, ['checkout', '-b', 'feat', c1]);
      writeFiles(repo, { 'b.txt': 'feat1\n' });
      gitIn(repo, ['add', '-A']);
      gitIn(repo, ['commit', '-m', 'feat1']);
      gitIn(repo, ['checkout', 'main']);
      gitIn(repo, ['merge', '--no-ff', 'feat', '-m', 'merge feat into main']);
      const mergeSha = gitIn(repo, ['rev-parse', 'HEAD']).trim();
      // Point origin/main to c2 (simulating remote default branch before merge)
      gitIn(repo, ['update-ref', 'refs/remotes/origin/main', c2]);

      const runHarness = (envExtra) =>
        execFileSync(bashExe, ['-c', harness], {
          encoding: 'utf8',
          env: {
            ...process.env,
            TARGET_DIR: repo,
            PR_BASE_SHA: '',
            BEFORE_SHA: '',
            ...envExtra,
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        }).trim();

      // 1. pull_request on merge commit: MUST use HEAD^1 (c2), NOT stale PR_BASE_SHA (c1)
      assert.equal(runHarness({ EVENT_NAME: 'pull_request', PR_BASE_SHA: c1 }), c2);

      // 2. push ending in a merge commit: MUST use BEFORE_SHA (c1), NOT HEAD^1 (c2)!
      assert.equal(runHarness({ EVENT_NAME: 'push', BEFORE_SHA: c1 }), c1);

      // 3. workflow_dispatch when HEAD != origin/main: resolves merge-base (c2)
      assert.equal(runHarness({ EVENT_NAME: 'workflow_dispatch' }), c2);

      // 4. workflow_dispatch when origin/main == HEAD (mergeSha): refuses HEAD self-compare -> __UNRESOLVED_BASE_REF__
      gitIn(repo, ['update-ref', 'refs/remotes/origin/main', mergeSha]);
      assert.equal(runHarness({ EVENT_NAME: 'workflow_dispatch' }), '__UNRESOLVED_BASE_REF__');
    } finally {
      cleanupDir(repo);
    }
  });
});

describe('Check #7: Cryptographic ECDSA signature + integrity + SLSA provenance regression gate', () => {
  function makeTestKeypair(keyid = 'SHA256:admission-test-key') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    return {
      keyid,
      keytype: 'ecdsa-sha2-nistp256',
      scheme: 'ecdsa-sha2-nistp256',
      key: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      expires: null,
      privateKey,
    };
  }

  function signPkg(privateKey, name, version, integrity) {
    return crypto.sign('sha256', Buffer.from(`${name}@${version}:${integrity}`, 'utf8'), privateKey).toString('base64');
  }

  it('passes valid ECDSA signature + matching integrity and computes SLSA provenance %', async () => {
    const kp = makeTestKeypair();
    const intZod = 'sha512-zodvalidhash==';
    const intOther = 'sha512-othervalidhash==';
    const sigZod = signPkg(kp.privateKey, 'zod', '4.6.7', intZod);
    const sigOther = signPkg(kp.privateKey, '@types/node', '24.19.5', intOther);

    const mockFetch = async (url) => {
      if (url.endsWith('/-/npm/v1/keys')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ keys: [{ keyid: kp.keyid, keytype: kp.keytype, scheme: kp.scheme, key: kp.key, expires: null }] }),
        };
      }
      if (url.endsWith('/zod/4.6.7')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dist: {
              integrity: intZod,
              signatures: [{ keyid: kp.keyid, sig: sigZod }],
              attestations: { provenance: { predicateType: 'https://slsa.dev/provenance/v1' } },
            },
          }),
        };
      }
      if (url.endsWith('/@types%2Fnode/24.19.5')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dist: {
              integrity: intOther,
              signatures: [{ keyid: kp.keyid, sig: sigOther }],
            },
          }),
        };
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const headSources = new Map([
      ['zod@4.6.7', { integritySet: new Set([intZod]) }],
      ['@types/node@24.19.5', { integritySet: new Set([intOther]) }],
    ]);

    const res = await checkProvenanceGate(
      [
        { name: 'zod', version: '4.6.7' },
        { name: '@types/node', version: '24.19.5' },
      ],
      { headLockfileSources: headSources, fetchFn: mockFetch, retryDelayMs: 0, mode: 'enforce' },
    );

    assert.equal(res.findings.length, 0);
    assert.equal(res.networkWarnings.length, 0);
    assert.equal(res.checkedCount, 2);
    assert.equal(res.verifiedCount, 2);
    assert.equal(res.slsaAttestedCount, 1);
    assert.equal(res.slsaCoveragePct, 50);
  });

  it('blocks INVALID_NPM_SIGNATURE, INTEGRITY_MISMATCH, and PROVENANCE_REGRESSION in enforce mode', async () => {
    const kp = makeTestKeypair();
    const realInt = 'sha512-realregistryhash==';
    const fakeLockInt = 'sha512-tamperedlockhash==';
    const validSigBase = signPkg(kp.privateKey, 'attested-lib', '1.0.0', 'sha512-basehash==');
    const validSigHead = signPkg(kp.privateKey, 'attested-lib', '1.1.0', 'sha512-headhash==');
    const badSig = signPkg(kp.privateKey, 'bad-sig-lib', '1.0.0', 'sha512-differentpayload==');
    const validSigMismatch = signPkg(kp.privateKey, 'mismatch-lib', '2.0.0', realInt);

    const mockFetch = async (url) => {
      if (url.endsWith('/-/npm/v1/keys')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ keys: [{ keyid: kp.keyid, keytype: kp.keytype, scheme: kp.scheme, key: kp.key, expires: null }] }),
        };
      }
      if (url.endsWith('/bad-sig-lib/1.0.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dist: { integrity: 'sha512-actual==', signatures: [{ keyid: kp.keyid, sig: badSig }] },
          }),
        };
      }
      if (url.endsWith('/mismatch-lib/2.0.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dist: { integrity: realInt, signatures: [{ keyid: kp.keyid, sig: validSigMismatch }] },
          }),
        };
      }
      if (url.endsWith('/attested-lib/1.0.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dist: {
              integrity: 'sha512-basehash==',
              signatures: [{ keyid: kp.keyid, sig: validSigBase }],
              attestations: { provenance: { predicateType: 'https://slsa.dev/provenance/v1' } },
            },
          }),
        };
      }
      if (url.endsWith('/attested-lib/1.1.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            dist: {
              integrity: 'sha512-headhash==',
              signatures: [{ keyid: kp.keyid, sig: validSigHead }],
            },
          }),
        };
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const headSources = new Map([
      ['bad-sig-lib@1.0.0', { integritySet: new Set(['sha512-actual==']) }],
      ['mismatch-lib@2.0.0', { integritySet: new Set([fakeLockInt]) }],
      ['attested-lib@1.1.0', { integritySet: new Set(['sha512-headhash==']) }],
    ]);
    const basePackages = new Map([['attested-lib@1.0.0', { name: 'attested-lib', version: '1.0.0' }]]);

    const res = await checkProvenanceGate(
      [
        { name: 'bad-sig-lib', version: '1.0.0' },
        { name: 'mismatch-lib', version: '2.0.0' },
        { name: 'attested-lib', version: '1.1.0' },
      ],
      {
        headLockfileSources: headSources,
        baseLockfilePackages: basePackages,
        fetchFn: mockFetch,
        retryDelayMs: 0,
        mode: 'enforce',
      },
    );

    const codes = res.findings.map((f) => f.code).sort();
    assert.deepEqual(codes, ['INTEGRITY_MISMATCH', 'INVALID_NPM_SIGNATURE', 'PROVENANCE_REGRESSION']);
    assert.ok(res.findings.every((f) => f.severity === 'error'));
  });

  it('integrates Check #7 end-to-end in runAdmissionGate and writes SLSA coverage into Markdown summary', async () => {
    const kp = makeTestKeypair();
    const baseInt = 'sha512-basezodhash==';
    const headInt = 'sha512-headzodhash==';
    const baseSig = signPkg(kp.privateKey, 'zod', '4.6.6', baseInt);
    const headSig = signPkg(kp.privateKey, 'zod', '4.6.7', headInt);
    const nowMs = Date.parse('2026-12-22T12:00:00Z');

    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'prov-e2e', dependencies: { zod: '^4.6.6' } }),
      'package-lock.json': JSON.stringify({
        name: 'prov-e2e',
        lockfileVersion: 3,
        packages: {
          '': { name: 'prov-e2e', version: '1.0.0' },
          'node_modules/zod': {
            version: '4.6.6',
            resolved: 'https://registry.npmjs.org/zod/-/zod-4.6.6.tgz',
            integrity: baseInt,
          },
        },
      }),
    });

    try {
      writeFiles(repo, {
        'package.json': JSON.stringify({ name: 'prov-e2e', dependencies: { zod: '^4.6.7' } }),
        'package-lock.json': JSON.stringify({
          name: 'prov-e2e',
          lockfileVersion: 3,
          packages: {
            '': { name: 'prov-e2e', version: '1.0.0' },
            'node_modules/zod': {
              version: '4.6.7',
              resolved: 'https://registry.npmjs.org/zod/-/zod-4.6.7.tgz',
              integrity: headInt,
            },
          },
        }),
      });

      const makeFetch = (headAttested) => async (url) => {
        if (url === 'https://api.osv.dev/v1/querybatch') {
          return { ok: true, status: 200, json: async () => ({ results: [{}] }) };
        }
        if (url.endsWith('/-/npm/v1/keys')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ keys: [{ keyid: kp.keyid, keytype: kp.keytype, scheme: kp.scheme, key: kp.key, expires: null }] }),
          };
        }
        if (url.endsWith('/zod')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ time: { '4.6.6': '2026-12-10T00:00:00Z', '4.6.7': '2026-12-15T00:00:00Z' } }),
          };
        }
        if (url.endsWith('/zod/4.6.6')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              dist: {
                integrity: baseInt,
                signatures: [{ keyid: kp.keyid, sig: baseSig }],
                attestations: { provenance: { predicateType: 'https://slsa.dev/provenance/v1' } },
              },
            }),
          };
        }
        if (url.endsWith('/zod/4.6.7')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              dist: {
                integrity: headInt,
                signatures: [{ keyid: kp.keyid, sig: headSig }],
                ...(headAttested ? { attestations: { provenance: { predicateType: 'https://slsa.dev/provenance/v1' } } } : {}),
              },
            }),
          };
        }
        throw new Error(`Unexpected URL: ${url}`);
      };

      const passReport = await runAdmissionGate(
        { cwd: repo, base: 'main', head: 'WORKTREE', mode: 'enforce', skipNetwork: false },
        { fetchFn: makeFetch(true), nowMs, retryDelayMs: 0 },
      );
      assert.equal(passReport.exitCode, 0);
      assert.equal(passReport.checks.provenance_gate.status, 'PASS');
      assert.equal(passReport.checks.provenance_gate.slsaCoveragePct, 100);
      const md = formatMarkdownSummary(passReport);
      assert.match(md, /\| Provenance & ECDSA \| `PASS` \| checked=1, verified=1, SLSA=1\/1 \(100%\) \|/);

      const regReport = await runAdmissionGate(
        { cwd: repo, base: 'main', head: 'WORKTREE', mode: 'enforce', skipNetwork: false },
        { fetchFn: makeFetch(false), nowMs, retryDelayMs: 0 },
      );
      assert.equal(regReport.exitCode, 1);
      assert.equal(regReport.checks.provenance_gate.status, 'FAIL');
      assert.ok(regReport.findings.some((f) => f.code === 'PROVENANCE_REGRESSION'));
    } finally {
      cleanupDir(repo);
    }
  });

  it('blocks MISSING_NPM_SIGNATURE, EXPIRED_KEY_SIGNATURE, fails closed on base 503 (allows 404), avoids co-installed multi-major false regressions, and detects same-version integrity swaps', async () => {
    const activeKp = makeTestKeypair('SHA256:active-k');
    const { publicKey: expPub, privateKey: expPriv } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const expiredKp = {
      keyid: 'SHA256:expired-k',
      keytype: 'ecdsa-sha2-nistp256',
      scheme: 'ecdsa-sha2-nistp256',
      key: expPub.export({ type: 'spki', format: 'der' }).toString('base64'),
      expires: '2025-01-29T00:00:00.000Z',
      privateKey: expPriv,
    };
    const nowMs = Date.parse('2026-12-22T12:00:00Z');

    const intUnsigned = 'sha512-unsigned==';
    const intExpired = 'sha512-expiredpost==';
    const intLegacy3 = 'sha512-legacy3==';
    const intBaseErr = 'sha512-baseerrhead==';
    const intBase404 = 'sha512-base404head==';

    const sigExpired = signPkg(expiredKp.privateKey, 'expired-pkg', '2.0.0', intExpired);
    const sigLegacy3 = signPkg(activeKp.privateKey, 'coinstalled', '3.0.0', intLegacy3);
    const sigBaseErr = signPkg(activeKp.privateKey, 'base-err-pkg', '2.0.0', intBaseErr);
    const sigBase404 = signPkg(activeKp.privateKey, 'base-404-pkg', '2.0.0', intBase404);

    const mockFetch = async (url) => {
      if (url.endsWith('/-/npm/v1/keys')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            keys: [
              { keyid: activeKp.keyid, keytype: activeKp.keytype, scheme: activeKp.scheme, key: activeKp.key, expires: null },
              { keyid: expiredKp.keyid, keytype: expiredKp.keytype, scheme: expiredKp.scheme, key: expiredKp.key, expires: expiredKp.expires },
            ],
          }),
        };
      }
      if (url.endsWith('/unsigned-pkg/1.0.0')) {
        return { ok: true, status: 200, json: async () => ({ dist: { integrity: intUnsigned, signatures: [] } }) };
      }
      if (url.endsWith('/expired-pkg/2.0.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ dist: { integrity: intExpired, signatures: [{ keyid: expiredKp.keyid, sig: sigExpired }] } }),
        };
      }
      if (url.endsWith('/expired-pkg')) {
        // Published AFTER key.expires -> must fail closed!
        return { ok: true, status: 200, json: async () => ({ time: { '2.0.0': '2025-05-01T00:00:00.000Z' } }) };
      }
      if (url.endsWith('/coinstalled/3.0.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ dist: { integrity: intLegacy3, signatures: [{ keyid: activeKp.keyid, sig: sigLegacy3 }] } }),
        };
      }
      if (url.endsWith('/coinstalled/5.0.0')) {
        throw new Error('Should NOT fetch co-installed base version 5.0.0 that remains in head!');
      }
      if (url.endsWith('/base-err-pkg/2.0.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ dist: { integrity: intBaseErr, signatures: [{ keyid: activeKp.keyid, sig: sigBaseErr }] } }),
        };
      }
      if (url.endsWith('/base-err-pkg/1.0.0')) {
        return { ok: false, status: 503, json: async () => ({}) };
      }
      if (url.endsWith('/base-404-pkg/2.0.0')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ dist: { integrity: intBase404, signatures: [{ keyid: activeKp.keyid, sig: sigBase404 }] } }),
        };
      }
      if (url.endsWith('/base-404-pkg/1.0.0')) {
        return { ok: false, status: 404, json: async () => ({}) };
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const headSources = new Map([
      ['unsigned-pkg@1.0.0', { integritySet: new Set([intUnsigned]) }],
      ['expired-pkg@2.0.0', { integritySet: new Set([intExpired]) }],
      ['coinstalled@3.0.0', { integritySet: new Set([intLegacy3]) }],
      ['base-err-pkg@2.0.0', { integritySet: new Set([intBaseErr]) }],
      ['base-404-pkg@2.0.0', { integritySet: new Set([intBase404]) }],
    ]);
    const basePackages = new Map([
      ['coinstalled@5.0.0', { name: 'coinstalled', version: '5.0.0' }],
      ['base-err-pkg@1.0.0', { name: 'base-err-pkg', version: '1.0.0' }],
      ['base-404-pkg@1.0.0', { name: 'base-404-pkg', version: '1.0.0' }],
    ]);
    // coinstalled@5.0.0 REMAINS in head alongside newly added coinstalled@3.0.0
    const headPackages = new Map([
      ['unsigned-pkg@1.0.0', { name: 'unsigned-pkg', version: '1.0.0' }],
      ['expired-pkg@2.0.0', { name: 'expired-pkg', version: '2.0.0' }],
      ['coinstalled@5.0.0', { name: 'coinstalled', version: '5.0.0' }],
      ['coinstalled@3.0.0', { name: 'coinstalled', version: '3.0.0' }],
      ['base-err-pkg@2.0.0', { name: 'base-err-pkg', version: '2.0.0' }],
      ['base-404-pkg@2.0.0', { name: 'base-404-pkg', version: '2.0.0' }],
    ]);

    const res = await checkProvenanceGate(
      [
        { name: 'unsigned-pkg', version: '1.0.0' },
        { name: 'expired-pkg', version: '2.0.0' },
        { name: 'coinstalled', version: '3.0.0' },
        { name: 'base-err-pkg', version: '2.0.0' },
        { name: 'base-404-pkg', version: '2.0.0' },
      ],
      {
        headLockfileSources: headSources,
        headLockfilePackages: headPackages,
        baseLockfilePackages: basePackages,
        fetchFn: mockFetch,
        nowMs,
        retryDelayMs: 0,
        mode: 'enforce',
      },
    );

    assert.ok(res.findings.some((f) => f.code === 'MISSING_NPM_SIGNATURE' && f.package === 'unsigned-pkg' && f.severity === 'error'));
    assert.ok(res.findings.some((f) => f.code === 'EXPIRED_KEY_SIGNATURE' && f.package === 'expired-pkg' && f.severity === 'error'));
    assert.ok(res.findings.some((f) => f.code === 'provenance_network_error' && f.package === 'base-err-pkg' && f.severity === 'error'));
    assert.equal(res.findings.some((f) => f.package === 'base-404-pkg'), false, 'Clean HTTP 404 base lookup should not fail');
    assert.equal(res.findings.some((f) => f.package === 'coinstalled'), false, 'Co-installed base major must not trigger false regression');

    // Same-version integrity swap detection via diffAddedLockfilePackages
    const swapped = diffAddedLockfilePackages(
      new Map([['zod@4.6.7', { name: 'zod', version: '4.6.7' }]]),
      new Map([['zod@4.6.7', { name: 'zod', version: '4.6.7' }]]),
      new Map([['zod@4.6.7', { integritySet: new Set(['sha512-A==']), hasBundled: false }]]),
      new Map([['zod@4.6.7', { integritySet: new Set(['sha512-B==']), hasBundled: false }]]),
    );
    assert.equal(swapped.length, 1);
    assert.equal(swapped[0].name, 'zod');
  });
});

describe('Check #8: Optional Fleet BOM alignment check (--bom, --enforce-bom, workflow input)', () => {
  it('warns on BOM drift in enforce mode by default, blocks only with --enforce-bom, and skips when BOM file is absent', async () => {
    const repo = createTempGitRepo({
      'package.json': JSON.stringify({ name: 'bom-demo', dependencies: { next: '^16.5.2', zod: '^4.6.7' } }),
      'package-lock.json': JSON.stringify({
        name: 'bom-demo',
        lockfileVersion: 3,
        packages: {
          '': { name: 'bom-demo', version: '1.0.0' },
          'node_modules/next': {
            version: '16.5.2',
            resolved: 'https://registry.npmjs.org/next/-/next-16.5.2.tgz',
            integrity: 'sha512-next==',
          },
          'node_modules/zod': {
            version: '4.6.7',
            resolved: 'https://registry.npmjs.org/zod/-/zod-4.6.7.tgz',
            integrity: 'sha512-zod==',
          },
        },
      }),
    });
    const bomPath = path.join(repo, 'fleet-bom.json');
    fs.writeFileSync(
      bomPath,
      JSON.stringify({ golden: { next: '16.5.3', react: '19.3.1', zod: '4.6.7' } }),
      'utf8',
    );

    try {
      // Change react to drifting version 19.2.8, keep next unchanged (should NOT warn on unchanged next), add aligned zod
      writeFiles(repo, {
        'package.json': JSON.stringify({
          name: 'bom-demo',
          dependencies: { next: '^16.5.2', react: '^19.2.8', zod: '^4.6.7' },
        }),
      });

      // Advisory by default even in enforce mode
      const advisory = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        bom: bomPath,
        enforceBom: false,
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(advisory.exitCode, 0);
      assert.equal(advisory.checks.bom_alignment.status, 'WARN');
      assert.equal(advisory.checks.bom_alignment.driftCount, 1);
      assert.ok(advisory.findings.some((f) => f.code === 'bom_version_drift' && f.package === 'react' && f.severity === 'warning'));
      assert.equal(advisory.findings.some((f) => f.package === 'next'), false);
      const md = formatMarkdownSummary(advisory);
      assert.match(md, /\| Fleet BOM Alignment \| `WARN` \| checked=1, drift=1 \(advisory\) \|/);

      // Blocking when --enforce-bom is enabled
      const enforced = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        bom: bomPath,
        enforceBom: true,
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(enforced.exitCode, 1);
      assert.equal(enforced.checks.bom_alignment.status, 'FAIL');
      assert.ok(enforced.findings.some((f) => f.code === 'bom_version_drift' && f.severity === 'error'));

      // Missing optional BOM file cleanly skips when enforceBom=false
      const skipped = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        bom: path.join(repo, 'does-not-exist.json'),
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(skipped.exitCode, 0);
      assert.equal(skipped.checks.bom_alignment.status, 'SKIPPED');

      // Missing BOM file MUST fail closed when --enforce-bom is set!
      const missingEnforced = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        bom: path.join(repo, 'does-not-exist.json'),
        enforceBom: true,
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(missingEnforced.exitCode, 1);
      assert.equal(missingEnforced.checks.bom_alignment.status, 'FAIL');
      assert.ok(missingEnforced.findings.some((f) => f.code === 'bom_file_missing' && f.severity === 'error'));

      // Empty BOM file (only toolchain keys) MUST fail closed when --enforce-bom is set!
      const emptyBomPath = path.join(repo, 'empty-bom.json');
      fs.writeFileSync(
        emptyBomPath,
        JSON.stringify({
          golden: { node: '24.22.2', pnpm: '12.26.0' },
          packages: {
            node: { kind: 'toolchain', golden: '24.22.2' },
            pnpm: { kind: 'toolchain', golden: '12.26.0' },
          },
        }),
        'utf8',
      );
      const loadedEmpty = loadFleetBom(emptyBomPath);
      assert.equal(loadedEmpty.loaded, true);
      assert.equal(loadedEmpty.empty, true);
      assert.equal(loadedEmpty.golden.has('node'), false, 'Toolchain pins must be excluded from npm BOM');
      assert.equal(loadedEmpty.golden.has('pnpm'), false, 'Toolchain pins must be excluded from npm BOM');

      const emptyEnforced = await runAdmissionGate({
        cwd: repo,
        base: 'main',
        head: 'WORKTREE',
        bom: emptyBomPath,
        enforceBom: true,
        skipNetwork: true,
        mode: 'enforce',
      });
      assert.equal(emptyEnforced.exitCode, 1);
      assert.ok(emptyEnforced.findings.some((f) => f.code === 'bom_file_empty' && f.severity === 'error'));

      // Strict BOM spec parsing: prerelease tags, upper-bound ranges (<=4.6.7), and npm: alias targets (incl. spoofed alias at golden version)
      const strictGolden = new Map([['zod', '4.6.7'], ['typescript', '6.0.3'], ['react', '19.3.1']]);
      const strictBase = new Map([['package.json', { dependencies: {} }]]);
      const strictHead = new Map([
        [
          'package.json',
          {
            dependencies: {
              zod: '^4.6.7-rc.1',
              'zod-alias': 'npm:zod@<=4.6.7',
              typescript: 'npm:@typescript/typescript6@^6.0.2',
              react: 'npm:@evil/react@19.3.1',
            },
          },
        ],
      ]);
      const strictRes = checkBomAlignment(strictBase, strictHead, strictGolden, { enforceBom: true });
      assert.equal(strictRes.driftCount, 4, 'Prerelease, <= range, drifting alias, and spoofed alias at golden version must all flag drift');
      assert.ok(strictRes.findings.some((f) => f.spec === '^4.6.7-rc.1' && f.current === '4.6.7-rc.1'));
      assert.ok(strictRes.findings.some((f) => f.spec === 'npm:zod@<=4.6.7'));
      assert.ok(strictRes.findings.some((f) => f.package === 'typescript'));
      assert.ok(strictRes.findings.some((f) => f.package === 'react' && f.spec === 'npm:@evil/react@19.3.1'));

      // CLI arg parsing for --bom and --enforce-bom
      const parsedArgs = parseCliArgs(['--bom', 'fleet-bom.json', '--enforce-bom']);
      assert.equal(parsedArgs.bom, 'fleet-bom.json');
      assert.equal(parsedArgs.enforceBom, true);

      // Reusable workflow exposes optional bom-file input and ALWAYS passes --bom when non-empty (no silent -f skip)
      const yml = fs.readFileSync(WORKFLOW_PATH, 'utf8');
      assert.match(yml, /^\s+bom-file:/m);
      assert.match(yml, /INPUT_BOM_FILE:\s*\$\{\{\s*inputs\.bom-file\s*\}\}/);
      assert.match(yml, /if \[ -n "\$INPUT_BOM_FILE" \]; then/);
      assert.equal(/\[ -f "\$INPUT_BOM_FILE" \]/.test(yml), false, 'Must not silently drop --bom when file is missing');
    } finally {
      cleanupDir(repo);
    }
  });
});

describe('Exported helpers sanity', () => {
  it('exposes pure helper functions for unit composition', () => {
    assert.equal(typeof checkBomAlignment, 'function');
    assert.equal(typeof checkLockfileIntegrity, 'function');
    assert.equal(typeof checkNewInstallScripts, 'function');
    assert.equal(typeof checkProvenanceGate, 'function');
    assert.equal(typeof checkRetiredPackages, 'function');
    assert.equal(typeof diffAddedLockfilePackages, 'function');
    assert.equal(typeof extractNpmInstallScriptPackages, 'function');
    assert.equal(typeof extractPnpmBuiltDependencies, 'function');
    assert.equal(typeof extractPnpmLockDetails, 'function');
    assert.equal(typeof extractPnpmLockPackages, 'function');
    assert.equal(typeof formatMarkdownSummary, 'function');
    assert.equal(typeof loadFleetBom, 'function');
    assert.equal(typeof verifyRegistryTarballUrl, 'function');
  });
});
