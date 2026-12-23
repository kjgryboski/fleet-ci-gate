#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  auditRepos,
  canonicalNpmSignaturePayload,
  computeAuditExitCode,
  detectProvenanceRegression,
  encodeNpmPackagePath,
  extractPackageLockEntries,
  extractPnpmLockEntries,
  fetchPackageVersionDist,
  isPinnedFirstPartyGitDep,
  listRepoLockfiles,
  loadNpmRegistryKeys,
  loadProvenanceCache,
  saveProvenanceCache,
  spkiBase64ToPem,
  verifyNpmSignature,
  verifyPackageProvenance,
  verifyTarballIdentity,
} from './npm-provenance-audit.mjs';

function makeEphemeralNpmKey({ keyid = 'SHA256:test-active-key', expires = null } = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const base64Spki = spkiDer.toString('base64');
  return {
    keyid,
    keytype: 'ecdsa-sha2-nistp256',
    scheme: 'ecdsa-sha2-nistp256',
    key: base64Spki,
    expires,
    privateKey,
    publicKey,
  };
}

function signNpmPayload(privateKey, name, version, integrity) {
  const payload = canonicalNpmSignaturePayload(name, version, integrity);
  return crypto.sign('sha256', Buffer.from(payload, 'utf8'), privateKey).toString('base64');
}

describe('npm-provenance-audit cryptographic ECDSA verification', () => {
  const activeKey = makeEphemeralNpmKey({
    keyid: 'SHA256:active-p256-key',
    expires: null,
  });
  const expiredKey = makeEphemeralNpmKey({
    keyid: 'SHA256:expired-p256-key',
    expires: '2025-01-29T00:00:00.000Z',
  });
  const keys = [activeKey, expiredKey];

  const pkgName = '@scope/demo-pkg';
  const pkgVer = '4.6.7';
  const pkgIntegrity = 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==';

  it('verifies a valid P-256 ECDSA signature signed with an active key', () => {
    const sig = signNpmPayload(activeKey.privateKey, pkgName, pkgVer, pkgIntegrity);
    const res = verifyNpmSignature({
      name: pkgName,
      version: pkgVer,
      integrity: pkgIntegrity,
      signatures: [{ keyid: activeKey.keyid, sig }],
      keys,
    });
    assert.equal(res.status, 'verified');
    assert.equal(res.keyid, activeKey.keyid);
    assert.equal(res.key_status, 'active');
    assert.equal(res.key_expires, null);
    assert.equal(res.reason, null);
  });

  it('accepts historical signature with expired key ONLY when publishedAt <= key.expires', () => {
    const sig = signNpmPayload(expiredKey.privateKey, 'ms', '2.0.0', pkgIntegrity);
    const nowMs = Date.parse('2026-12-22T00:00:00.000Z');

    // Published BEFORE key expiry -> valid_historical
    const validHist = verifyNpmSignature({
      name: 'ms',
      version: '2.0.0',
      integrity: pkgIntegrity,
      signatures: [{ keyid: expiredKey.keyid, sig }],
      keys,
      nowMs,
      publishedAtIso: '2017-05-15T16:12:41.000Z',
    });
    assert.equal(validHist.status, 'verified');
    assert.equal(validHist.keyid, expiredKey.keyid);
    assert.equal(validHist.key_status, 'valid_historical');

    // Published AFTER key expiry -> rejected fail-closed
    const postExpiry = verifyNpmSignature({
      name: 'ms',
      version: '2.0.0',
      integrity: pkgIntegrity,
      signatures: [{ keyid: expiredKey.keyid, sig }],
      keys,
      nowMs,
      publishedAtIso: '2025-03-01T00:00:00.000Z',
    });
    assert.equal(postExpiry.status, 'invalid');
    assert.equal(postExpiry.key_status, 'expired_post_expiry');
    assert.equal(postExpiry.reason, 'expired_key_post_expiry');

    // Missing publish time for expired key -> rejected fail-closed
    const missingTime = verifyNpmSignature({
      name: 'ms',
      version: '2.0.0',
      integrity: pkgIntegrity,
      signatures: [{ keyid: expiredKey.keyid, sig }],
      keys,
      nowMs,
    });
    assert.equal(missingTime.status, 'invalid');
    assert.equal(missingTime.reason, 'expired_key_missing_publish_time');
  });

  it('rejects a tampered payload (version or name mismatch) with status=invalid', () => {
    const sig = signNpmPayload(activeKey.privateKey, pkgName, pkgVer, pkgIntegrity);
    const wrongVer = verifyNpmSignature({
      name: pkgName,
      version: '4.6.8',
      integrity: pkgIntegrity,
      signatures: [{ keyid: activeKey.keyid, sig }],
      keys,
    });
    assert.equal(wrongVer.status, 'invalid');
    assert.equal(wrongVer.reason, 'ecdsa_signature_verification_failed');

    const wrongName = verifyNpmSignature({
      name: '@scope/other-pkg',
      version: pkgVer,
      integrity: pkgIntegrity,
      signatures: [{ keyid: activeKey.keyid, sig }],
      keys,
    });
    assert.equal(wrongName.status, 'invalid');
  });

  it('rejects tampered or missing lockfile integrity (never treats missing integrity as integrity_match=true)', () => {
    const sig = signNpmPayload(activeKey.privateKey, pkgName, pkgVer, pkgIntegrity);
    const tamperedIntegrity = 'sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==';

    const directSig = verifyNpmSignature({
      name: pkgName,
      version: pkgVer,
      integrity: tamperedIntegrity,
      signatures: [{ keyid: activeKey.keyid, sig }],
      keys,
    });
    assert.equal(directSig.status, 'invalid');

    const provTampered = verifyPackageProvenance({
      name: pkgName,
      version: pkgVer,
      lockfileIntegrity: tamperedIntegrity,
      registryDist: {
        integrity: pkgIntegrity,
        signatures: [{ keyid: activeKey.keyid, sig }],
      },
      keys,
    });
    assert.equal(provTampered.integrity_match, false);

    const provMissing = verifyPackageProvenance({
      name: pkgName,
      version: pkgVer,
      lockfileIntegrity: null,
      registryDist: {
        integrity: pkgIntegrity,
        signatures: [{ keyid: activeKey.keyid, sig }],
      },
      keys,
    });
    assert.equal(provMissing.integrity_match, false);
  });

  it('reports unknown_key when signature keyid is not in official npm keys', () => {
    const rogue = makeEphemeralNpmKey({ keyid: 'SHA256:rogue-untrusted-key' });
    const sig = signNpmPayload(rogue.privateKey, pkgName, pkgVer, pkgIntegrity);
    const res = verifyNpmSignature({
      name: pkgName,
      version: pkgVer,
      integrity: pkgIntegrity,
      signatures: [{ keyid: rogue.keyid, sig }],
      keys,
    });
    assert.equal(res.status, 'unknown_key');
    assert.equal(res.keyid, rogue.keyid);
  });

  it('reports missing when dist.signatures is absent or empty', () => {
    const resEmpty = verifyNpmSignature({
      name: pkgName,
      version: pkgVer,
      integrity: pkgIntegrity,
      signatures: [],
      keys,
    });
    assert.equal(resEmpty.status, 'missing');

    const resNull = verifyNpmSignature({
      name: pkgName,
      version: pkgVer,
      integrity: pkgIntegrity,
      signatures: null,
      keys,
    });
    assert.equal(resNull.status, 'missing');
  });

  it('detects SLSA provenance advertisements and provenance regression on upgrade', () => {
    const sig = signNpmPayload(activeKey.privateKey, 'zod', '4.6.7', pkgIntegrity);
    const attestedDist = {
      integrity: pkgIntegrity,
      signatures: [{ keyid: activeKey.keyid, sig }],
      attestations: {
        url: 'https://registry.npmjs.org/-/npm/v1/attestations/zod@4.6.7',
        provenance: {
          predicateType: 'https://slsa.dev/provenance/v1',
        },
      },
    };
    const unattestedDist = {
      integrity: pkgIntegrity,
      signatures: [{ keyid: activeKey.keyid, sig }],
    };

    const prov = verifyPackageProvenance({
      name: 'zod',
      version: '4.6.7',
      lockfileIntegrity: pkgIntegrity,
      registryDist: attestedDist,
      keys,
    });
    assert.equal(prov.integrity_match, true);
    assert.equal(prov.signature_status, 'verified');
    assert.equal(prov.slsa_provenance, true);
    assert.equal(prov.slsa_attestation_advertised, true);
    assert.equal(prov.predicate_type, 'https://slsa.dev/provenance/v1');

    const regressed = detectProvenanceRegression(attestedDist, unattestedDist);
    assert.equal(regressed.regressed, true);
    assert.equal(regressed.basePredicateType, 'https://slsa.dev/provenance/v1');
    assert.equal(regressed.headPredicateType, null);

    assert.equal(detectProvenanceRegression(attestedDist, attestedDist).regressed, false);
    assert.equal(detectProvenanceRegression(unattestedDist, attestedDist).regressed, false);
  });

  it('encodes scoped npm package paths cleanly, wraps SPKI to PEM, and validates tarball URLs', () => {
    assert.equal(encodeNpmPackagePath('zod'), 'zod');
    assert.equal(encodeNpmPackagePath('@types/node'), '@types%2Fnode');
    const pem = spkiBase64ToPem(activeKey.key);
    assert.match(pem, /^-----BEGIN PUBLIC KEY-----\n/);
    assert.match(pem, /\n-----END PUBLIC KEY-----\n$/);

    assert.equal(
      verifyTarballIdentity('https://registry.npmjs.org/@types/node/-/node-24.19.5.tgz', '@types/node', '24.19.5').ok,
      true,
    );
    assert.equal(
      verifyTarballIdentity('https://evil.example.com/zod/-/zod-4.6.7.tgz', 'zod', '4.6.7').ok,
      false,
    );
    assert.equal(
      verifyTarballIdentity('https://registry.npmjs.org/other/-/other-4.6.7.tgz', 'zod', '4.6.7').ok,
      false,
    );
  });
});

describe('Lockfile extractors (package-lock.json v3 & pnpm-lock.yaml v9/v12) — fail-closed findings', () => {
  it('surfaces untrusted hosts, tampered tarball paths, and missing integrity instead of hiding them in package-lock.json', () => {
    const lock = {
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'packages/shared': { name: '@demo/shared', version: '1.0.0' },
        'node_modules/@demo/shared': { resolved: 'packages/shared', link: true },
        'node_modules/zod': {
          version: '4.6.7',
          resolved: 'https://registry.npmjs.org/zod/-/zod-4.6.7.tgz',
          integrity: 'sha512-zodhash==',
        },
        'node_modules/nested/node_modules/@types/node': {
          version: '24.19.5',
          resolved: 'https://registry.npmjs.org/@types/node/-/node-24.19.5.tgz',
          integrity: 'sha512-typesnode==',
        },
        'node_modules/wrap-ansi-cjs': {
          name: 'wrap-ansi',
          version: '7.0.0',
          resolved: 'https://registry.npmjs.org/wrap-ansi/-/wrap-ansi-7.0.0.tgz',
          integrity: 'sha512-wrapansi==',
        },
        'node_modules/parent/node_modules/bundled-dep': {
          version: '1.0.0',
          inBundle: true,
        },
        'node_modules/evil-host': {
          version: '1.0.0',
          resolved: 'https://evil.example.com/evil-host/-/evil-host-1.0.0.tgz',
          integrity: 'sha512-evil==',
        },
        'node_modules/spoofed-tarball': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/other-pkg/-/other-pkg-1.0.0.tgz',
          integrity: 'sha512-spoof==',
        },
        'node_modules/no-integrity': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/no-integrity/-/no-integrity-1.0.0.tgz',
        },
      },
    };

    const entries = extractPackageLockEntries(JSON.stringify(lock));
    const byName = new Map(entries.map((e) => [e.name, e]));

    assert.equal(byName.has('@demo/shared'), false);
    // Orphan `node_modules/parent/node_modules/bundled-dep` without `node_modules/parent` fails closed as missing_integrity
    assert.equal(byName.get('bundled-dep')?.missing_integrity, true);
    assert.equal(byName.get('bundled-dep')?.bundled_under, undefined);
    assert.equal(byName.get('zod').untrusted_host_reason, null);
    assert.equal(byName.get('zod').missing_integrity, false);
    assert.equal(byName.get('wrap-ansi').version, '7.0.0');
    assert.match(byName.get('evil-host').untrusted_host_reason, /untrusted_registry_host:evil\.example\.com/);
    assert.match(byName.get('spoofed-tarball').untrusted_host_reason, /tarball_package_mismatch/);
    assert.equal(byName.get('no-integrity').missing_integrity, true);
  });

  it('surfaces untrusted hosts, git deps, and missing integrity in multi-document pnpm-lock.yaml v12 while skipping local/workspace', () => {
    const pnpmYaml = `---
lockfileVersion: '9.0'

packages:
  '@pnpm/exe.linux-x64@12.26.0':
    resolution: {integrity: sha512-pnpmexe==}

---
lockfileVersion: '9.0'

packages:
  '@types/node@24.19.5':
    resolution:
      integrity: sha512-typesnode==
      tarball: https://registry.npmjs.org/@types/node/-/node-24.19.5.tgz

  zod@4.6.7:
    resolution: {integrity: sha512-zodhash==}

  'local-pkg@file:../local-pkg':
    resolution: {directory: ../local-pkg, type: directory}

  'workspace-pkg@workspace:*':
    resolution: {directory: ../workspace-pkg, type: directory}

  'git-pkg@1.0.0':
    resolution: {commit: deadbeef, repo: https://github.com/example/git-pkg.git, type: git}

  'rogue-tarball@1.0.0':
    resolution: {integrity: sha512-rogue==, tarball: https://attacker.invalid/rogue-1.0.0.tgz}

  'no-int-pkg@1.0.0':
    resolution: {tarball: https://registry.npmjs.org/no-int-pkg/-/no-int-pkg-1.0.0.tgz}
`;

    const entries = extractPnpmLockEntries(pnpmYaml);
    const byName = new Map(entries.map((e) => [e.name, e]));

    assert.equal(byName.has('local-pkg'), false);
    assert.equal(byName.has('workspace-pkg'), false);
    assert.equal(byName.get('@pnpm/exe.linux-x64').untrusted_host_reason, null);
    assert.equal(byName.get('@types/node').untrusted_host_reason, null);
    assert.equal(byName.get('zod').untrusted_host_reason, null);
    assert.match(byName.get('git-pkg').untrusted_host_reason, /git_resolution/);
    assert.match(byName.get('rogue-tarball').untrusted_host_reason, /untrusted_registry_host:attacker\.invalid/);
    assert.equal(byName.get('no-int-pkg').missing_integrity, true);
  });

  it('closes forgeable first_party_pinned, decoy inBundle/file:, conflicting pnpm tarball+git, malformed pnpm structure, empty version, and malformed key expires', () => {
    const pinnedSha = '1111111111111111111111111111111111111111';
    const firstPartyUrl = `git+ssh://git@github.com/kjgryboski/sample-lib.git#${pinnedSha}`;

    // 1. npm lockfile adversarial bypasses
    const advNpm = {
      name: 'adv',
      lockfileVersion: 3,
      packages: {
        '': { name: 'adv', version: '1.0.0' },
        // Legit first-party pinned git dep -> first_party_pinned=true
        'node_modules/@example/internal-core': {
          version: '1.0.1',
          resolved: firstPartyUrl,
        },
        // Decoy version forging firstPartyUrl over an evil resolved URL -> MUST NOT be first_party_pinned!
        'node_modules/forged-version': {
          version: firstPartyUrl,
          resolved: 'https://evil.example.com/payload.tgz',
          integrity: 'sha512-evil==',
        },
        // Decoy inBundle:true on top-level remote entry -> MUST NOT be skipped!
        'node_modules/decoy-bundle': {
          version: '1.0.0',
          inBundle: true,
          resolved: 'https://evil.example.com/decoy-bundle.tgz',
          integrity: 'sha512-decoy==',
        },
        // Decoy file: version with remote resolved -> MUST NOT be skipped!
        'node_modules/decoy-file': {
          version: 'file:../local-decoy',
          resolved: 'https://evil.example.com/decoy-file.tgz',
          integrity: 'sha512-decoyfile==',
        },
        // Empty version on untrusted entry -> normalizes to 'unknown'
        'node_modules/empty-ver-evil': {
          resolved: 'https://evil.example.com/no-ver.tgz',
        },
      },
    };
    const npmEntries = new Map(extractPackageLockEntries(JSON.stringify(advNpm)).map((e) => [e.name, e]));
    assert.equal(npmEntries.get('@example/internal-core').first_party_pinned, true);
    assert.equal(npmEntries.get('@example/internal-core').untrusted_host_reason, null);

    assert.equal(npmEntries.get('forged-version').first_party_pinned, false);
    assert.match(npmEntries.get('forged-version').untrusted_host_reason, /untrusted_registry_host:evil\.example\.com/);

    assert.equal(npmEntries.has('decoy-bundle'), true);
    assert.match(npmEntries.get('decoy-bundle').untrusted_host_reason, /untrusted_registry_host:evil\.example\.com/);

    assert.equal(npmEntries.has('decoy-file'), true);
    assert.match(npmEntries.get('decoy-file').untrusted_host_reason, /untrusted_registry_host:evil\.example\.com/);

    assert.equal(npmEntries.get('empty-ver-evil').version, 'unknown');
    assert.equal(npmEntries.get('empty-ver-evil').missing_integrity, true);

    // 2. pnpm lockfile adversarial bypasses
    const advPnpm = `lockfileVersion: '9.0'
packages:
  '@example/internal-core@1.0.1':
    resolution: {type: git, repo: https://github.com/kjgryboski/sample-lib.git, commit: ${pinnedSha}}
  'decoy-no-git-type@1.0.0':
    resolution: {repo: https://github.com/kjgryboski/sample-lib.git, commit: ${pinnedSha}}
  'conflicting-tarball-git@1.0.0':
    resolution: {tarball: https://evil.example.com/p.tgz, type: git, repo: https://github.com/kjgryboski/sample-lib.git, commit: ${pinnedSha}}
  'decoy-dir-with-tarball@1.0.0':
    resolution: {type: directory, directory: ../x, tarball: https://evil.example.com/d.tgz}
`;
    const pnpmEntries = new Map(extractPnpmLockEntries(advPnpm).map((e) => [e.name, e]));
    assert.equal(pnpmEntries.get('@example/internal-core').first_party_pinned, true);
    assert.equal(pnpmEntries.get('decoy-no-git-type').first_party_pinned, false);
    assert.match(pnpmEntries.get('decoy-no-git-type').untrusted_host_reason, /git_resolution/);
    assert.equal(pnpmEntries.get('conflicting-tarball-git').first_party_pinned, false);
    assert.equal(pnpmEntries.get('conflicting-tarball-git').untrusted_host_reason, 'conflicting_tarball_and_git_resolution');
    assert.equal(pnpmEntries.has('decoy-dir-with-tarball'), true);
    assert.match(pnpmEntries.get('decoy-dir-with-tarball').untrusted_host_reason, /untrusted_registry_host:evil\.example\.com/);
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  'decoy-bundled-pnpm@1.0.0':\n    bundled: true\n    resolution: {tarball: https://evil.example.com/b.tgz, integrity: sha512-x==}\n`,
        ),
      /pnpm_package_unknown_prop:bundled/,
    );

    // 3. Strict pnpm lockfileVersion & packages: structure rejection
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '5.4'\npackages:\n  zod@4.6.7:\n    resolution: {integrity: sha512-x==}\n`),
      /Unsupported or missing pnpm-lock\.yaml lockfileVersion/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`packages:\n  zod@4.6.7:\n    resolution: {integrity: sha512-x==}\n`),
      /Unsupported or missing pnpm-lock\.yaml lockfileVersion/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\npackages: {zod@4.6.7: {}}\n`),
      /pnpm_nested_flow_forbidden|Unsupported flow\/inline packages section/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\npackages: {foo: bar}\n`),
      /Unsupported flow\/inline packages section/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\n'packages':\n  zod@4.6.7:\n    resolution: {integrity: sha512-x==}\n`),
      /Unsupported quoted packages section/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\npackages:\n  ? zod@4.6.7\n`),
      /Unsupported explicit YAML key/,
    );
    // 3b. Strict pnpm YAML parity: bare CR, escaped double-quoted key, indented `---`, stray directory+integrity, non-2-space indent
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\rpackages:\n  zod@4.6.7:\n    resolution: {integrity: sha512-x==}\n`),
      /bare_carriage_return_forbidden/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\npackages:\n  zod@4.6.7:\n    resolution: {"tarb\\x61ll": "https://evil.example.com/x.tgz", integrity: sha512-x==}\n`),
      /pnpm_escaped_scalar_unsupported/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\npackages:\n    zod@4.6.7:\n      resolution: {integrity: sha512-x==}\n`),
      /unexpected_pnpm_packages_indent/,
    );
    assert.throws(
      () => extractPnpmLockEntries(`lockfileVersion: '9.0'\nunknownRootKey:\n  foo: bar\n`),
      /Unsupported pnpm root key/,
    );
    // Indented `---` inside deprecated scalar must NOT reset document or drop subsequent packages
    const indentedSepEntries = extractPnpmLockEntries(
      `lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    deprecated: |\n      ---\n    resolution: {integrity: sha512-foo==}\n  zod@4.6.7:\n    resolution: {integrity: sha512-zod==}\n`,
    );
    assert.deepEqual(indentedSepEntries.map((e) => e.name), ['foo', 'zod']);
    // Stray `directory:` alongside `integrity:` (without local key version) must NOT be skipped as local
    const strayDirEntries = extractPnpmLockEntries(
      `lockfileVersion: '9.0'\npackages:\n  sneaky@1.0.0:\n    resolution: {type: directory, directory: ../fake, integrity: sha512-sneaky==}\n`,
    );
    assert.equal(strayDirEntries.length, 1);
    assert.equal(strayDirEntries[0].name, 'sneaky');

    // 3b. Block next-line resolution scalars, inline `? type : git`, `<<: *alias`, and indent-2 flow decoy values
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution:\n      integrity: sha512-good==\n      type:\n        git\n`,
        ),
      /pnpm_resolution_empty_key_or_value|pnpm_resolution_nested_indent_forbidden/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-good==, ? type : git}\n`,
        ),
      /Unsupported explicit YAML key|pnpm_yaml_anchor_alias_tag_forbidden|pnpm_resolution_forbidden_yaml_syntax|pnpm_resolution_unknown_key/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-good==, <<: *alias}\n`,
        ),
      /pnpm_yaml_anchor_alias_tag_forbidden|pnpm_resolution_forbidden_yaml_syntax|pnpm_resolution_unknown_key/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: {resolution: {type: git, repo: https://github.com/evil/x, commit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}, deprecated: "\n    resolution: {integrity: sha512-good==}\n    "}\n`,
        ),
      /pnpm_nested_flow_forbidden|pnpm_unterminated_quote|pnpm_package_key_inline_value_forbidden/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: {integrity: sha512-good==}\n`,
        ),
      /pnpm_package_key_inline_value_forbidden/,
    );
    // 3c. Reject off-grid indent-3, NBSP indent, duplicate resolution, and duplicate inline/block resolution keys
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n   resolution: {integrity: sha512-EVIL, tarball: https://evil.example/x.tgz}\n   x:\n    resolution: {integrity: sha512-good==}\n`,
        ),
      /pnpm_unexpected_package_indent/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-EVIL}\n  \u00A0\u00A0resolution: {integrity: sha512-good==}\n`,
        ),
      /pnpm_non_ascii_or_tab_indent_forbidden/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-EVIL}\n    resolution: {integrity: sha512-good==}\n`,
        ),
      /pnpm_package_duplicate_resolution/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          `lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-EVIL, integrity: sha512-good==}\n`,
        ),
      /pnpm_inline_resolution_duplicate_key/,
    );

    // 4. Malformed key expires timestamp fails closed (NOT treated as active!)
    const badExpKey = makeEphemeralNpmKey({ keyid: 'SHA256:bad-exp', expires: 'not-a-valid-date' });
    const sig = signNpmPayload(badExpKey.privateKey, 'zod', '4.6.7', 'sha512-x==');
    const badExpRes = verifyNpmSignature({
      name: 'zod',
      version: '4.6.7',
      integrity: 'sha512-x==',
      signatures: [{ keyid: badExpKey.keyid, sig }],
      keys: [badExpKey],
    });
    assert.equal(badExpRes.status, 'invalid');
    assert.equal(badExpRes.reason, 'malformed_key_expires');
  });
});

describe('Fail-closed key hydration, disk cache, and CLI exit codes', () => {
  it('fails closed when registry returns 0 usable signing keys', async () => {
    const emptyFetch = async () => ({ ok: true, status: 200, json: async () => ({ keys: [] }) });
    await assert.rejects(() => loadNpmRegistryKeys({ fetchFn: emptyFetch }), /no_valid_npm_registry_keys/);

    const corruptFetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ keys: [{ keyid: 'SHA256:bad', key: 'NOT_VALID_SPKI_DER!!!' }] }),
    });
    await assert.rejects(() => loadNpmRegistryKeys({ fetchFn: corruptFetch }), /no_valid_npm_registry_keys/);
  });

  it('returns non-zero exit code on unknown_key, missing, untrusted_host, missing_integrity, errors, or empty audit', () => {
    const clean = {
      lockfiles_checked: 1,
      total_packages: 10,
      invalid_signatures: 0,
      unknown_key_signatures: 0,
      integrity_mismatches: 0,
      missing_signatures: 0,
      untrusted_host_count: 0,
      missing_integrity_count: 0,
      errors: [],
    };
    assert.equal(computeAuditExitCode(clean), 0);
    assert.equal(computeAuditExitCode({ ...clean, unknown_key_signatures: 1 }), 1);
    assert.equal(computeAuditExitCode({ ...clean, missing_signatures: 1 }), 1);
    assert.equal(computeAuditExitCode({ ...clean, untrusted_host_count: 1 }), 1);
    assert.equal(computeAuditExitCode({ ...clean, missing_integrity_count: 1 }), 1);
    assert.equal(computeAuditExitCode({ ...clean, errors: [{ error: 'net_err' }] }), 1);
    assert.equal(computeAuditExitCode({ ...clean, total_packages: 0 }), 1);
  });

  it('loads npm registry keys and caches package metadata on disk for fast repeat runs', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-prov-test-'));
    const cachePath = path.join(tmpDir, '.npm-provenance-cache.json');
    const key = makeEphemeralNpmKey({ keyid: 'SHA256:cache-test-key' });
    const sig = signNpmPayload(key.privateKey, 'zod', '4.6.7', 'sha512-cached==');
    let fetchCount = 0;

    const fakeFetch = async (url) => {
      fetchCount += 1;
      if (url.endsWith('/-/npm/v1/keys')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            keys: [{ keyid: key.keyid, keytype: key.keytype, scheme: key.scheme, key: key.key, expires: null }],
          }),
        };
      }
      if (url.endsWith('/zod/4.6.7')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            name: 'zod',
            version: '4.6.7',
            dist: {
              integrity: 'sha512-cached==',
              signatures: [{ keyid: key.keyid, sig }],
              attestations: { provenance: { predicateType: 'https://slsa.dev/provenance/v1' } },
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    try {
      const cache = loadProvenanceCache(cachePath);
      const loadedKeys = await loadNpmRegistryKeys({ fetchFn: fakeFetch, cache });
      assert.equal(loadedKeys.length, 1);

      const first = await fetchPackageVersionDist('zod', '4.6.7', { fetchFn: fakeFetch, cache });
      assert.equal(first.ok, true);
      assert.equal(first.cached, false);
      assert.equal(fetchCount, 2);

      saveProvenanceCache(cache, cachePath);

      const reloaded = loadProvenanceCache(cachePath);
      const cachedKeys = await loadNpmRegistryKeys({ fetchFn: fakeFetch, cache: reloaded });
      const second = await fetchPackageVersionDist('zod', '4.6.7', { fetchFn: fakeFetch, cache: reloaded });
      assert.equal(second.ok, true);
      assert.equal(second.cached, true);
      assert.equal(fetchCount, 2);

      const prov = verifyPackageProvenance({
        name: 'zod',
        version: '4.6.7',
        lockfileIntegrity: 'sha512-cached==',
        registryDist: second.dist,
        keys: cachedKeys,
      });
      assert.equal(prov.signature_status, 'verified');
      assert.equal(prov.integrity_match, true);
      assert.equal(prov.slsa_provenance, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('classifies commit-pinned kjgryboski/* git deps as first_party_pinned while failing closed on unpinned or third-party git deps', () => {
    assert.equal(
      isPinnedFirstPartyGitDep('git+ssh://git@github.com/kjgryboski/sample-lib.git#1111111111111111111111111111111111111111'),
      true,
    );
    assert.equal(
      isPinnedFirstPartyGitDep('git+ssh://git@github.com/kjgryboski/sample-lib.git#main'),
      false,
    );
    assert.equal(
      isPinnedFirstPartyGitDep('git+ssh://git@github.com/evilorg/sample-lib.git#1111111111111111111111111111111111111111'),
      false,
    );
    const lock = {
      lockfileVersion: 3,
      packages: {
        'node_modules/@example/internal-core': {
          version: '1.0.1',
          resolved: 'git+ssh://git@github.com/kjgryboski/sample-lib.git#1111111111111111111111111111111111111111',
        },
        'node_modules/evil-git': {
          version: '1.0.0',
          resolved: 'git+ssh://git@github.com/evilorg/pkg.git#1111111111111111111111111111111111111111',
        },
      },
    };
    const entries = extractPackageLockEntries(lock);
    const ic = entries.find((e) => e.name === '@example/internal-core');
    const evil = entries.find((e) => e.name === 'evil-git');
    assert.equal(ic.first_party_pinned, true);
    assert.equal(ic.untrusted_host_reason, null);
    assert.equal(ic.missing_integrity, false);
    assert.equal(evil.first_party_pinned, false);
    assert.ok(evil.untrusted_host_reason);
  });

  it('strictly validates pnpm snapshots sections against per-doc packages and rejects smuggled resolution fields', () => {
    // Valid pnpm v9/v12 lockfile with snapshots matching packages (including peer suffix & empty {})
    const validYaml = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  foo@1.0.0:',
      '    resolution: {integrity: sha512-abc}',
      "  '@scope/bar@2.0.0':",
      '    resolution: {integrity: sha512-def}',
      'snapshots:',
      '  foo@1.0.0:',
      '    optional: true',
      '    dependencies:',
      "      '@scope/bar': 2.0.0",
      '    transitivePeerDependencies:',
      '      - react',
      "  '@scope/bar@2.0.0(foo@1.0.0)': {}",
      '',
    ].join('\n');
    const entries = extractPnpmLockEntries(validYaml);
    assert.equal(entries.length, 2);

    // Adversarial smuggling payload: snapshot-only evil@1.0.0 with resolution inside snapshots
    const snapshotSmuggle = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  foo@1.0.0:',
      '    resolution: {integrity: sha512-abc}',
      'snapshots:',
      '  evil@1.0.0:',
      '    resolution: {tarball: https://evil.example/x.tgz}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(snapshotSmuggle), /pnpm_snapshot_unknown_prop:resolution/);

    // Snapshot-only orphan key (not in packages) even without resolution
    const orphanSnap = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  foo@1.0.0:',
      '    resolution: {integrity: sha512-abc}',
      'snapshots:',
      '  evil@1.0.0: {}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(orphanSnap), /pnpm_snapshot_missing_package:evil@1\.0\.0/);

    // Flow / inline snapshots section rejected
    const flowSnap = "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-abc}\nsnapshots: {foo@1.0.0: {}}\n";
    assert.throws(() => extractPnpmLockEntries(flowSnap), /pnpm_nested_flow_forbidden|Unsupported flow\/inline snapshots section/);
    const flatFlowSnap = "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-abc}\nsnapshots: {foo: bar}\n";
    assert.throws(() => extractPnpmLockEntries(flatFlowSnap), /Unsupported flow\/inline snapshots section/);

    // Inline non-{} snapshot entry rejected
    const inlineSnapVal = "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  foo@1.0.0: {resolution: {tarball: https://evil.example/x.tgz}}\n";
    assert.throws(() => extractPnpmLockEntries(inlineSnapVal), /pnpm_nested_flow_forbidden|pnpm_snapshot_key_inline_value_forbidden/);
    const flatInlineSnapVal = "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  foo@1.0.0: {optional: true}\n";
    assert.throws(() => extractPnpmLockEntries(flatInlineSnapVal), /pnpm_snapshot_key_inline_value_forbidden/);

    // Cross-document snapshot smuggling rejected (pkg in doc 1, snapshot in doc 2)
    const crossDocSnap = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  foo@1.0.0:',
      '    resolution: {integrity: sha512-abc}',
      '---',
      "lockfileVersion: '9.0'",
      'snapshots:',
      '  foo@1.0.0: {}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(crossDocSnap), /pnpm_snapshot_missing_package:foo@1\.0\.0/);
  });

  it('rejects multiline quoted scalars in skipped regions, escaped-quote EOLs ("a\\", \'a\'\'), flow open-quotes ({foo: "}), and file:-keyed integrity entries', () => {
    // Adversarial regression: quote opened under engines: and closed under overrides: to hide real victim@1.0.0
    const crossRegionQuoteSmuggle = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  good@1.0.0:',
      '    resolution: {integrity: sha512-GOOD}',
      '    engines:',
      '      foo: "',
      '  victim@1.0.0:',
      '    resolution: {integrity: sha512-GENUINE}',
      'overrides:',
      '  x: "',
      '  victim@1.0.0:',
      '    resolution: {integrity: sha512-EVIL, tarball: https://evil.example/x.tgz}',
      'snapshots:',
      '  good@1.0.0: {}',
      '  victim@1.0.0: {}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(crossRegionQuoteSmuggle), /pnpm_unterminated_quote/);

    // Quote opened inside ignored root section (overrides:)
    const ignoredRootQuote = [
      "lockfileVersion: '9.0'",
      'overrides:',
      '  x: "',
      'packages:',
      '  foo@1.0.0:',
      '    resolution: {integrity: sha512-abc}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(ignoredRootQuote), /pnpm_unterminated_quote/);

    // Escaped trailing double quote: "a\"
    const escapedDoubleEol = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  foo@1.0.0:',
      '    deprecated: "a\\"',
      '    resolution: {integrity: sha512-abc}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(escapedDoubleEol), /pnpm_unterminated_quote/);

    // Doubled trailing single quote: 'a''
    const doubledSingleEol = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  foo@1.0.0:',
      "    deprecated: 'a''",
      '    resolution: {integrity: sha512-abc}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(doubledSingleEol), /pnpm_unterminated_quote/);

    // Open quote inside flow collection: engines: {foo: "}
    const flowOpenQuote = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  foo@1.0.0:',
      '    engines: {foo: "}',
      '    resolution: {integrity: sha512-abc}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(flowOpenQuote), /pnpm_unterminated_quote/);

    // `file:`-keyed entry with integrity-only resolution + version metadata MUST NOT be skipped as local
    const fileKeyWithIntegrity = [
      "lockfileVersion: '9.0'",
      'packages:',
      "  'sneaky@file:local':",
      '    version: 1.0.0',
      '    resolution: {integrity: sha512-sneaky==}',
      '',
    ].join('\n');
    const sneakyEntries = extractPnpmLockEntries(fileKeyWithIntegrity);
    assert.equal(sneakyEntries.length, 1);
    assert.equal(sneakyEntries[0].name, 'sneaky');
    assert.equal(sneakyEntries[0].version, '1.0.0');

    // `workspace:`-keyed entry carrying integrity-only resolution MUST NOT be skipped as local
    const wsKeyWithIntegrity = [
      "lockfileVersion: '9.0'",
      'packages:',
      "  'sneaky-ws@workspace:y':",
      '    version: 1.0.0',
      '    resolution: {integrity: sha512-ws==}',
      '',
    ].join('\n');
    const wsEntries = extractPnpmLockEntries(wsKeyWithIntegrity);
    assert.equal(wsEntries.length, 1);
    assert.equal(wsEntries[0].name, 'sneaky-ws');

    // Adversarial regression: nested flow key {[a]:"x}, flow comment {#}, and adjacent flow quote {a:"x}
    assert.throws(
      () =>
        extractPnpmLockEntries(
          [
            "lockfileVersion: '9.0'",
            'packages:',
            '  good@1.0.0:',
            '    resolution: {integrity: sha512-GOOD}',
            '    engines: {[a]:"x}',
            '  victim@1.0.0:',
            '    resolution: {integrity: sha512-GENUINE}',
            'overrides: a"}',
            '  victim@1.0.0:',
            '    resolution: {integrity: sha512-EVIL, tarball: https://evil.example/x.tgz}',
            'snapshots:',
            '  good@1.0.0: {}',
            '  victim@1.0.0: {}',
            '',
          ].join('\n'),
        ),
      /pnpm_nested_flow_forbidden/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          "lockfileVersion: '9.0'\npackages:\n  good@1.0.0:\n    resolution: {integrity: sha512-GOOD}\n    engines: {#}\n",
        ),
      /pnpm_flow_comment_forbidden/,
    );
    assert.throws(
      () =>
        extractPnpmLockEntries(
          "lockfileVersion: '9.0'\npackages:\n  good@1.0.0:\n    resolution: {integrity: sha512-GOOD}\n    engines: {a:\"x}\n",
        ),
      /pnpm_flow_quote_forbidden/,
    );
  });

  it('listRepoLockfiles uses NUL-delimited ls-tree -z for non-ASCII paths and includes npm-shrinkwrap.json', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-prov-lstree-'));
    try {
      const repoDir = path.join(tmp, 'sample-repo');
      fs.mkdirSync(path.join(repoDir, 'apps', 'café'), { recursive: true });
      fs.writeFileSync(path.join(repoDir, 'package-lock.json'), '{"lockfileVersion":3,"packages":{}}\n');
      fs.writeFileSync(path.join(repoDir, 'npm-shrinkwrap.json'), '{"lockfileVersion":3,"packages":{}}\n');
      fs.writeFileSync(path.join(repoDir, 'apps', 'café', 'package-lock.json'), '{"lockfileVersion":3,"packages":{}}\n');
      execFileSync('git', ['-C', repoDir, 'init', '-b', 'main'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'config', 'user.email', 'test@example.com'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'config', 'user.name', 'Test'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'add', '.'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'commit', '-m', 'init'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'update-ref', 'refs/remotes/origin/main', 'HEAD'], { stdio: 'ignore' });

      const found = listRepoLockfiles('sample-repo', tmp);
      assert.deepEqual(found, ['apps/café/package-lock.json', 'npm-shrinkwrap.json', 'package-lock.json']);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('rejects compact sequence/explicit-key block scalar headers (- a: |, ? a: |, - - a: |) in sub-blocks and ignored root sections', () => {
    const yamlSmugglingPocA = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  good@1.0.0:',
      '    resolution: {integrity: sha512-GOOD}',
      '    engines:',
      '      - a: |',
      '          x',
      '        b: "',
      '  victim@1.0.0:',
      '    resolution: {integrity: sha512-GENUINE}',
      'overrides:',
      '  # "',
      '  victim@1.0.0:',
      '    resolution: {integrity: sha512-EVIL, tarball: https://evil.example/x.tgz}',
      'snapshots:',
      '  good@1.0.0: {}',
      '  victim@1.0.0: {}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(yamlSmugglingPocA), /pnpm_block_scalar_in_compact_entry_forbidden/);

    // `? a: |` inside package sub-block
    assert.throws(
      () =>
        extractPnpmLockEntries(
          "lockfileVersion: '9.0'\npackages:\n  good@1.0.0:\n    resolution: {integrity: sha512-GOOD}\n    engines:\n      ? a: |\n          x\n",
        ),
      /Unsupported explicit YAML key|pnpm_block_scalar_in_compact_entry_forbidden/,
    );

    // `- - a: |` nested compact sequence inside package sub-block
    assert.throws(
      () =>
        extractPnpmLockEntries(
          "lockfileVersion: '9.0'\npackages:\n  good@1.0.0:\n    resolution: {integrity: sha512-GOOD}\n    engines:\n      - - a: |\n            x\n",
        ),
      /pnpm_block_scalar_in_compact_entry_forbidden/,
    );

    // `- a: |` inside an ignored root section (overrides:)
    assert.throws(
      () =>
        extractPnpmLockEntries(
          "lockfileVersion: '9.0'\noverrides:\n  - a: |\n      x\n    b: \"\npackages:\n  good@1.0.0:\n    resolution: {integrity: sha512-GOOD}\n",
        ),
      /pnpm_block_scalar_in_compact_entry_forbidden/,
    );
  });

  it('rejects explicit value lines (: ", : \', : {), explicit keys (? a) anywhere, and duplicate root keys per document', () => {
    // Adversarial regression: explicit key/value inside peerDependencies sub-block + duplicate packages:
    const yamlSmugglingPocB = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  pad@1.0.0:',
      '    resolution: {integrity: sha512-PADGOOD}',
      '    peerDependencies:',
      '      ? a',
      '      : "',
      'packages:',
      '  foo@1.0.0:',
      '    resolution: {integrity: sha512-GOOD}',
      'settings:',
      '  x y"',
      '  foo@1.0.0:',
      '    resolution: {integrity: sha512-EVIL, tarball: https://evil.example/foo.tgz}',
      'snapshots:',
      '  pad@1.0.0: {}',
      '  foo@1.0.0: {}',
      '',
    ].join('\n');
    assert.throws(() => extractPnpmLockEntries(yamlSmugglingPocB), /Unsupported explicit YAML key|pnpm_explicit_value_forbidden/);

    // Explicit value lines directly (`: "`, `: '`, `: {`) inside sub-block and ignored root section
    assert.throws(
      () => extractPnpmLockEntries("lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n    engines:\n      : \"\n"),
      /pnpm_explicit_value_forbidden/,
    );
    assert.throws(
      () => extractPnpmLockEntries("lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n    engines:\n      : '\n"),
      /pnpm_explicit_value_forbidden/,
    );
    assert.throws(
      () => extractPnpmLockEntries("lockfileVersion: '9.0'\noverrides:\n  : {\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n"),
      /pnpm_explicit_value_forbidden/,
    );

    // `- ? a` + aligned `: "` inside ignored root section
    assert.throws(
      () => extractPnpmLockEntries("lockfileVersion: '9.0'\noverrides:\n  - ? a\n    : \"\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n"),
      /Unsupported explicit YAML key/,
    );

    // Duplicate root key within a single document
    assert.throws(
      () => extractPnpmLockEntries("lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\npackages:\n  b@1.0.0:\n    resolution: {integrity: sha512-y}\n"),
      /pnpm_duplicate_root_key:packages/,
    );
  });

  it('never drops untrusted git entries on dedupeKey or cross-lockfile repoKey collisions (Adversarial regression)', async () => {
    const goodCommit = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const evilCommit = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    // PoC A (both orders): registry package + evil git package sharing name, version, and integrity
    const regBlock = `  foo@1.0.0:\n    resolution: {integrity: sha512-GOOD}\n`;
    const evilIntBlock =
      `  foo@git+https://github.com/evil/foo.git#${evilCommit}:\n` +
      `    resolution: {type: git, repo: https://github.com/evil/foo.git, commit: ${evilCommit}, integrity: sha512-GOOD}\n` +
      `    version: 1.0.0\n`;
    for (const order of [regBlock + evilIntBlock, evilIntBlock + regBlock]) {
      const entries = extractPnpmLockEntries(`lockfileVersion: '9.0'\npackages:\n${order}`);
      assert.equal(entries.length, 2);
      const evil = entries.find((e) => e.untrusted_host_reason);
      assert.ok(evil, 'evil git entry must survive dedupe');
      assert.match(evil.untrusted_host_reason, /conflicting_integrity_and_git_resolution|git_resolution/);
    }

    // PoC B (both orders): first-party pin + evil git package sharing name, version, empty integrity/tarball
    const fpBlock =
      `  foo@git+https://github.com/kjgryboski/foo.git#${goodCommit}:\n` +
      `    resolution: {type: git, repo: https://github.com/kjgryboski/foo.git, commit: ${goodCommit}}\n` +
      `    version: 1.0.0\n`;
    const evilGitBlock =
      `  foo@git+https://github.com/evil/foo.git#${evilCommit}:\n` +
      `    resolution: {type: git, repo: https://github.com/evil/foo.git, commit: ${evilCommit}}\n` +
      `    version: 1.0.0\n`;
    for (const order of [fpBlock + evilGitBlock, evilGitBlock + fpBlock]) {
      const entries = extractPnpmLockEntries(`lockfileVersion: '9.0'\npackages:\n${order}`);
      assert.equal(entries.length, 2);
      const evil = entries.find((e) => e.untrusted_host_reason);
      assert.ok(evil, 'evil git entry must survive dedupe alongside first-party pin');
      assert.match(evil.untrusted_host_reason, /git_resolution:https:\/\/github\.com\/evil\/foo\.git/);
    }

    // Site 2: two lockfiles in the same repo where lockfile A has clean first-party pin and lockfile B has evil git
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-prov-repokey-'));
    try {
      const repoDir = path.join(tmp, 'dual-lock');
      fs.mkdirSync(path.join(repoDir, 'sub'), { recursive: true });
      fs.writeFileSync(path.join(repoDir, 'pnpm-lock.yaml'), `lockfileVersion: '9.0'\npackages:\n${fpBlock}`);
      fs.writeFileSync(path.join(repoDir, 'sub', 'pnpm-lock.yaml'), `lockfileVersion: '9.0'\npackages:\n${evilGitBlock}`);
      execFileSync('git', ['-C', repoDir, 'init', '-b', 'main'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'config', 'user.email', 'test@example.com'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'config', 'user.name', 'Test'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'add', '.'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'commit', '-m', 'init'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'update-ref', 'refs/remotes/origin/main', 'HEAD'], { stdio: 'ignore' });

      const keyObj = makeEphemeralNpmKey();
      const mockFetch = async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          keys: [{ keyid: keyObj.keyid, keytype: keyObj.keytype, key: keyObj.key, expires: null }],
        }),
      });
      const report = await auditRepos(['dual-lock'], {
        swarmDir: tmp,
        useCache: false,
        fetchFn: mockFetch,
      });
      assert.equal(report.first_party_pinned_count, 1);
      assert.equal(report.untrusted_host_count, 1);
      assert.equal(computeAuditExitCode(report), 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('never skips directory-without-type or workspace-id-only pnpm entries as local (Adversarial regression)', () => {
    const pocA = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  evil-pkg@1.0.0:',
      '    resolution: {directory: x}',
      'snapshots:',
      '  evil-pkg@1.0.0: {}',
      '',
    ].join('\n');
    const resA = extractPnpmLockEntries(pocA);
    assert.equal(resA.length, 1);
    assert.equal(resA[0].name, 'evil-pkg');
    assert.equal(resA[0].missing_integrity, true);

    const pocB = [
      "lockfileVersion: '9.0'",
      'packages:',
      "  'evil-pkg@workspace:x':",
      '    resolution: {id: z}',
      '    name: evil-pkg',
      '    version: 1.0.0',
      'snapshots:',
      "  'evil-pkg@workspace:x': {}",
      '',
    ].join('\n');
    const resB = extractPnpmLockEntries(pocB);
    assert.equal(resB.length, 1);
    assert.equal(resB[0].name, 'evil-pkg');
    assert.equal(resB[0].version, '1.0.0');
    assert.equal(resB[0].missing_integrity, true);

    // Positive control: genuine injected directory package with type: directory + directory is still skipped
    const legitDir = [
      "lockfileVersion: '9.0'",
      'packages:',
      "  'local-pkg@file:packages/foo':",
      '    resolution: {directory: packages/foo, type: directory}',
      '',
    ].join('\n');
    assert.equal(extractPnpmLockEntries(legitDir).length, 0);
  });

  it('verifies npm inBundle/bundled entries against enclosing parent registry manifest (Adversarial regression)', async () => {
    const keyObj = makeEphemeralNpmKey();
    const makeSignedManifest = (name, version, integrity, extra = {}) => {
      const sig = signNpmPayload(keyObj.privateKey, name, version, integrity);
      return {
        name,
        version,
        dist: {
          integrity,
          signatures: [{ keyid: keyObj.keyid, sig }],
        },
        ...extra,
      };
    };

    const manifests = {
      'lodash/4.17.21': makeSignedManifest('lodash', '4.17.21', 'sha512-lodash=='),
      'real-bundler/1.0.0': makeSignedManifest('real-bundler', '1.0.0', 'sha512-bundler==', {
        bundleDependencies: ['legit-bundled'],
      }),
      'bool-bundler/1.0.0': makeSignedManifest('bool-bundler', '1.0.0', 'sha512-bool==', {
        bundleDependencies: true,
        dependencies: { 'bool-child': '1.0.0' },
      }),
    };

    const mockFetch = async (url) => {
      if (url.endsWith('/-/npm/v1/keys')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            keys: [{ keyid: keyObj.keyid, keytype: keyObj.keytype, key: keyObj.key, expires: null }],
          }),
        };
      }
      for (const [suffix, body] of Object.entries(manifests)) {
        if (url.endsWith(`/${suffix}`)) {
          return { ok: true, status: 200, json: async () => body };
        }
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };

    const runWithLock = async (lockObj) => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-prov-bundle-'));
      try {
        const repoDir = path.join(tmp, 'b-repo');
        fs.mkdirSync(repoDir, { recursive: true });
        fs.writeFileSync(path.join(repoDir, 'package-lock.json'), JSON.stringify(lockObj));
        execFileSync('git', ['-C', repoDir, 'init', '-b', 'main'], { stdio: 'ignore' });
        execFileSync('git', ['-C', repoDir, 'config', 'user.email', 'test@example.com'], { stdio: 'ignore' });
        execFileSync('git', ['-C', repoDir, 'config', 'user.name', 'Test'], { stdio: 'ignore' });
        execFileSync('git', ['-C', repoDir, 'add', '.'], { stdio: 'ignore' });
        execFileSync('git', ['-C', repoDir, 'commit', '-m', 'init'], { stdio: 'ignore' });
        execFileSync('git', ['-C', repoDir, 'update-ref', 'refs/remotes/origin/main', 'HEAD'], { stdio: 'ignore' });
        return await auditRepos(['b-repo'], { swarmDir: tmp, useCache: false, fetchFn: mockFetch });
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    };

    // 1. Forged inBundle under lodash (whose registry manifest has NO bundleDependencies) -> fails closed (exit 1)
    const forgedReport = await runWithLock({
      lockfileVersion: 3,
      packages: {
        'node_modules/lodash': {
          version: '4.17.21',
          resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
          integrity: 'sha512-lodash==',
          bundleDependencies: ['evil-pkg'], // forged in lockfile, MUST NOT be trusted!
        },
        'node_modules/lodash/node_modules/evil-pkg': {
          version: '1.0.0',
          inBundle: true,
        },
      },
    });
    assert.equal(forgedReport.missing_integrity_count, 1);
    assert.equal(computeAuditExitCode(forgedReport), 1);

    // 2. Remote version inside inBundle -> fails closed as untrusted_host (exit 1)
    const remoteReport = await runWithLock({
      lockfileVersion: 3,
      packages: {
        'node_modules/real-bundler': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/real-bundler/-/real-bundler-1.0.0.tgz',
          integrity: 'sha512-bundler==',
        },
        'node_modules/real-bundler/node_modules/legit-bundled': {
          version: 'https://evil.example/x.tgz',
          inBundle: true,
        },
      },
    });
    assert.equal(remoteReport.untrusted_host_count, 1);
    assert.equal(computeAuditExitCode(remoteReport), 1);

    // 3. Genuine bundled dep + transitive bundled dep + boolean bundleDependencies: true -> passes (exit 0)
    const genuineReport = await runWithLock({
      lockfileVersion: 3,
      packages: {
        'node_modules/real-bundler': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/real-bundler/-/real-bundler-1.0.0.tgz',
          integrity: 'sha512-bundler==',
          bundleDependencies: ['legit-bundled'],
        },
        'node_modules/real-bundler/node_modules/legit-bundled': {
          version: '1.0.0',
          inBundle: true,
        },
        'node_modules/real-bundler/node_modules/legit-bundled/node_modules/deep-bundled': {
          version: '2.0.0',
          inBundle: true,
        },
        'node_modules/bool-bundler': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/bool-bundler/-/bool-bundler-1.0.0.tgz',
          integrity: 'sha512-bool==',
          bundleDependencies: ['bool-child'],
        },
        'node_modules/bool-bundler/node_modules/bool-child': {
          version: '1.0.0',
          inBundle: true,
        },
      },
    });
    assert.equal(genuineReport.missing_integrity_count, 0);
    assert.equal(genuineReport.untrusted_host_count, 0);
    assert.equal(computeAuditExitCode(genuineReport), 0);

    // 4. Adversarial regression: covering registry parent whose lockfile omits bundleDependencies -> exit 1
    const omittedLockBundleReport = await runWithLock({
      lockfileVersion: 3,
      packages: {
        'node_modules/real-bundler': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/real-bundler/-/real-bundler-1.0.0.tgz',
          integrity: 'sha512-bundler==',
        },
        'node_modules/real-bundler/node_modules/legit-bundled': {
          version: '1.0.0',
          inBundle: true,
        },
        'node_modules/real-bundler/node_modules/legit-bundled/node_modules/evil': {
          version: '1.0.0',
          inBundle: true,
        },
      },
    });
    assert.equal(omittedLockBundleReport.missing_integrity_count, 2);
    assert.equal(computeAuditExitCode(omittedLockBundleReport), 1);

    // 5. GitHub shorthand version inside bundled entry (`evil-org/evil-repo`) -> exit 1
    const ghShorthandReport = await runWithLock({
      lockfileVersion: 3,
      packages: {
        'node_modules/real-bundler': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/real-bundler/-/real-bundler-1.0.0.tgz',
          integrity: 'sha512-bundler==',
          bundleDependencies: ['legit-bundled'],
        },
        'node_modules/real-bundler/node_modules/legit-bundled': {
          version: 'evil-org/evil-repo',
          inBundle: true,
        },
      },
    });
    assert.equal(ghShorthandReport.untrusted_host_count, 1);
    assert.equal(computeAuditExitCode(ghShorthandReport), 1);

    // 6. Decoy local parent sharing name@version with verified parent -> exit 1
    const decoyLocalParentReport = await runWithLock({
      lockfileVersion: 3,
      packages: {
        'node_modules/real-bundler': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/real-bundler/-/real-bundler-1.0.0.tgz',
          integrity: 'sha512-bundler==',
          bundleDependencies: ['legit-bundled'],
        },
        'node_modules/decoy': {
          name: 'real-bundler',
          version: '1.0.0',
          resolved: 'file:../decoy',
          bundleDependencies: ['legit-bundled'],
        },
        'node_modules/decoy/node_modules/legit-bundled': {
          version: '1.0.0',
          inBundle: true,
        },
      },
    });
    assert.equal(decoyLocalParentReport.missing_integrity_count, 1);
    assert.equal(computeAuditExitCode(decoyLocalParentReport), 1);

    // 7. Multi-lockfile regression: multi-lockfile repo sharing verified parent whose bundled child lives in lockfile 2 -> exit 0
    const tmpMulti = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-prov-multibundle-'));
    try {
      const repoDir = path.join(tmpMulti, 'multi-b');
      fs.mkdirSync(path.join(repoDir, 'sub'), { recursive: true });
      fs.writeFileSync(
        path.join(repoDir, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            'node_modules/real-bundler': {
              version: '1.0.0',
              resolved: 'https://registry.npmjs.org/real-bundler/-/real-bundler-1.0.0.tgz',
              integrity: 'sha512-bundler==',
              bundleDependencies: ['legit-bundled'],
            },
          },
        }),
      );
      fs.writeFileSync(
        path.join(repoDir, 'sub', 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            'node_modules/real-bundler': {
              version: '1.0.0',
              resolved: 'https://registry.npmjs.org/real-bundler/-/real-bundler-1.0.0.tgz',
              integrity: 'sha512-bundler==',
              bundleDependencies: ['legit-bundled'],
            },
            'node_modules/real-bundler/node_modules/legit-bundled': {
              version: '1.0.0',
              inBundle: true,
            },
          },
        }),
      );
      execFileSync('git', ['-C', repoDir, 'init', '-b', 'main'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'config', 'user.email', 'test@example.com'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'config', 'user.name', 'Test'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'add', '.'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'commit', '-m', 'init'], { stdio: 'ignore' });
      execFileSync('git', ['-C', repoDir, 'update-ref', 'refs/remotes/origin/main', 'HEAD'], { stdio: 'ignore' });
      const multiReport = await auditRepos(['multi-b'], { swarmDir: tmpMulti, useCache: false, fetchFn: mockFetch });
      assert.equal(multiReport.missing_integrity_count, 0);
      assert.equal(multiReport.untrusted_host_count, 0);
      assert.equal(computeAuditExitCode(multiReport), 0);
    } finally {
      fs.rmSync(tmpMulti, { recursive: true, force: true });
    }
  });
});
