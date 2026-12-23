'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');

const recovery = require('../src/service-recovery.cjs');
const {
    PINNED_PROXY_053_SHA256,
    POLICY_INVARIANTS,
    sha256,
    buildManifest,
    assertSafeRelativePath,
    assertSafeRootDir,
    assertSafeDescendant,
    validateConfigBytes,
    validateServiceIdentity,
    validateManifest,
    backupService,
    verifyBackup,
    restoreService,
    recoverInterruptedBackup,
    recoverInterruptedRestore
} = recovery;
const { createSyntheticServiceFixture } = require('../ci/Integra-RC19-Recovery.cjs');

function makeSandbox(t, prefix = 'integra-rc19-test-') {
    const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
    t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 }));
    return root;
}

function assertInvariants(obj) {
    assert.equal(obj.production, 'BLOCKED');
    assert.equal(obj.dispatchAuthorized, false);
    assert.equal(obj.serviceChanged, false);
    assert.equal(obj.realCredentialAccess, 'NOT_TESTED');
}

function getDeadPid() {
    const proc = spawnSync(process.execPath, ['-e', 'process.exit(0)'], {
        shell: false,
        stdio: 'ignore',
        timeout: 5000
    });
    assert.equal(proc.error, undefined);
    assert.ok(Number.isSafeInteger(proc.pid) && proc.pid > 0);
    try {
        process.kill(proc.pid, 0);
        assert.fail('expected dead child pid');
    } catch (e) {
        assert.equal(e.code, 'ESRCH');
    }
    return proc.pid;
}

function makeLockPayload({ pid, opId, operation, hostname = os.hostname() || 'unknown-host' }) {
    return {
        pid,
        opId,
        operation,
        hostname,
        nonce: 'a'.repeat(32),
        at: new Date().toISOString()
    };
}

function assertNoLeftoverTempOrLocks(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        assert.equal(entry.name.endsWith('.tmp'), false, `leftover tmp file: ${entry.name}`);
        assert.equal(entry.name.endsWith('.lock'), false, `leftover lock file: ${entry.name}`);
        assert.equal(entry.name.startsWith('.tmp-'), false, `leftover tmp dir: ${entry.name}`);
    }
    const stagingDir = path.join(dir, 'staging');
    if (fs.existsSync(stagingDir)) {
        assert.deepEqual(fs.readdirSync(stagingDir), []);
    }
    const backupsDir = path.join(dir, 'backups');
    if (fs.existsSync(backupsDir)) {
        for (const name of fs.readdirSync(backupsDir)) {
            assert.equal(name.startsWith('.tmp-'), false, `leftover backup tmp dir: ${name}`);
        }
    }
}

test('successful complete synthetic backup creates versioned manifest and SHA-256 digests', t => {
    const root = makeSandbox(t);
    const srcDir = path.join(root, 'src');
    const backupDir = path.join(root, 'backup');
    const f = createSyntheticServiceFixture(srcDir);

    const res = backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-complete-v1',
        dependencies: f.dependencies,
        expectedIdentity: f.serviceIdentity,
        expectedProxySha256: f.proxySha256
    });

    assert.equal(res.milestone, 'RC19');
    assert.equal(res.status, 'BACKUP_VERIFIED');
    assert.equal(res.fileCount, 5);
    assert.match(res.manifestDigest, /^[a-f0-9]{64}$/);
    assertInvariants(res);

    const slotDir = path.join(backupDir, 'backups', 'rc19-complete-v1');
    const verified = verifyBackup({
        backupSlotDir: slotDir,
        expectedIdentity: f.serviceIdentity,
        expectedProxySha256: f.proxySha256
    });
    assert.equal(verified.status, 'MANIFEST_VERIFIED');
    assert.equal(verified.manifestDigest, res.manifestDigest);
    assertInvariants(verified);
    assertNoLeftoverTempOrLocks(backupDir);
});

test('successful complete synthetic restoration stages, activates slot, and passes stdio health check', async t => {
    const root = makeSandbox(t);
    const srcDir = path.join(root, 'src');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');
    const f = createSyntheticServiceFixture(srcDir);

    backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-restore-v1',
        dependencies: f.dependencies,
        expectedIdentity: f.serviceIdentity,
        expectedProxySha256: f.proxySha256
    });

    const restored = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-restore-v1'),
        slotsRoot,
        slotName: 'slot-1',
        expectedIdentity: f.serviceIdentity,
        expectedProxySha256: f.proxySha256
    });

    assert.equal(restored.status, 'RESTORE_VERIFIED');
    assert.equal(restored.activeSlot, 'slot-1');
    assert.equal(restored.previousSlot, null);
    assert.equal(restored.healthCheck.passed, true);
    assert.equal(restored.healthCheck.toolCount, 9);
    assert.equal(restored.healthCheck.nonceVerified, true);
    assert.equal(restored.healthCheck.envClean, true);
    assert.equal(restored.rollback.triggered, false);
    assertInvariants(restored);
    assertNoLeftoverTempOrLocks(slotsRoot);
});

test('corrupted backup payload is rejected before modifying any slot', async t => {
    const root = makeSandbox(t);
    const srcDir = path.join(root, 'src');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');
    const f = createSyntheticServiceFixture(srcDir);

    backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-corrupt',
        dependencies: f.dependencies,
        expectedIdentity: f.serviceIdentity
    });

    const slotDir = path.join(backupDir, 'backups', 'rc19-corrupt');
    fs.appendFileSync(path.join(slotDir, 'payload', 'server.mjs'), '\n// tampered\n');

    await assert.rejects(
        () => restoreService({ backupSlotDir: slotDir, slotsRoot, slotName: 'slot-1' }),
        { message: 'HASH_MISMATCH' }
    );
    assert.equal(fs.existsSync(path.join(slotsRoot, 'active.json')), false);
    assertNoLeftoverTempOrLocks(slotsRoot);
});

test('missing server file is rejected during backup and restore', async t => {
    const root = makeSandbox(t);
    const srcMissing = path.join(root, 'src-missing');
    const backupDir = path.join(root, 'backup');
    const fMissing = createSyntheticServiceFixture(srcMissing, { includeServer: false });

    assert.throws(
        () => backupService({
            sourceDir: srcMissing,
            backupDir,
            backupId: 'missing-server-src',
            dependencies: fMissing.dependencies
        }),
        { message: 'MISSING_FILE' }
    );

    const srcOk = path.join(root, 'src-ok');
    const fOk = createSyntheticServiceFixture(srcOk);
    backupService({
        sourceDir: srcOk,
        backupDir,
        backupId: 'ok-then-deleted',
        dependencies: fOk.dependencies
    });
    const backupSlot = path.join(backupDir, 'backups', 'ok-then-deleted');
    fs.unlinkSync(path.join(backupSlot, 'payload', 'server.mjs'));

    await assert.rejects(
        () => restoreService({
            backupSlotDir: backupSlot,
            slotsRoot: path.join(root, 'slots-root'),
            slotName: 'slot-1'
        }),
        { message: 'MISSING_FILE' }
    );
});

test('missing configuration fixture and raw secrets in config are rejected', async t => {
    const root = makeSandbox(t);
    const srcNoCfg = path.join(root, 'src-nocfg');
    const backupDir = path.join(root, 'backup');
    const fNoCfg = createSyntheticServiceFixture(srcNoCfg, { includeConfig: false });

    assert.throws(
        () => backupService({
            sourceDir: srcNoCfg,
            backupDir,
            backupId: 'missing-cfg',
            dependencies: fNoCfg.dependencies
        }),
        { message: 'MISSING_FILE' }
    );

    const srcRawSecret = path.join(root, 'src-secret');
    const fSecret = createSyntheticServiceFixture(srcRawSecret, {
        extraConfig: { apiKey: 'sk-live-unprotected-1234567890' }
    });
    assert.throws(
        () => backupService({
            sourceDir: srcRawSecret,
            backupDir,
            backupId: 'raw-secret',
            dependencies: fSecret.dependencies
        }),
        { message: 'RAW_SECRET_FORBIDDEN' }
    );

    assert.throws(
        () => validateConfigBytes(Buffer.from(JSON.stringify({ privateKey: '-----BEGIN RSA PRIVATE KEY-----\nABC' }))),
        { message: 'RAW_SECRET_FORBIDDEN' }
    );
    assert.throws(
        () => validateConfigBytes(Buffer.from(JSON.stringify({ token: 'ghp_abcdefghijklmnopqrstuvwxyz' }))),
        { message: 'RAW_SECRET_FORBIDDEN' }
    );
});

test('incorrect manifest hash and pinned proxy digest mismatch are rejected', async t => {
    const root = makeSandbox(t);
    const srcDir = path.join(root, 'src');
    const backupDir = path.join(root, 'backup');
    const f = createSyntheticServiceFixture(srcDir);

    assert.throws(
        () => backupService({
            sourceDir: srcDir,
            backupDir,
            backupId: 'pin-mismatch',
            dependencies: f.dependencies,
            expectedProxySha256: PINNED_PROXY_053_SHA256
        }),
        { message: 'PROXY_PIN_MISMATCH' }
    );

    backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'bad-manifest-digest',
        dependencies: f.dependencies
    });
    const backupSlot = path.join(backupDir, 'backups', 'bad-manifest-digest');
    const manifestPath = path.join(backupSlot, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    manifest.manifestDigest = '0'.repeat(64);
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    assert.throws(() => verifyBackup({ backupSlotDir: backupSlot }), { message: 'MANIFEST_DIGEST_MISMATCH' });
    await assert.rejects(
        () => restoreService({
            backupSlotDir: backupSlot,
            slotsRoot: path.join(root, 'slots-root'),
            slotName: 'slot-1'
        }),
        { message: 'MANIFEST_DIGEST_MISMATCH' }
    );
});

test('unexpected additional file in source, backup, or staged slot is rejected', async t => {
    const root = makeSandbox(t);
    const srcExtra = path.join(root, 'src-extra');
    const backupDir = path.join(root, 'backup');
    const fExtra = createSyntheticServiceFixture(srcExtra);
    fs.writeFileSync(path.join(srcExtra, 'unexpected.txt'), 'rogue');

    assert.throws(
        () => backupService({
            sourceDir: srcExtra,
            backupDir,
            backupId: 'extra-in-src',
            dependencies: fExtra.dependencies
        }),
        { message: 'UNEXPECTED_FILE' }
    );

    const srcOk = path.join(root, 'src-ok');
    const fOk = createSyntheticServiceFixture(srcOk);
    backupService({
        sourceDir: srcOk,
        backupDir,
        backupId: 'extra-in-backup',
        dependencies: fOk.dependencies
    });
    const backupSlot = path.join(backupDir, 'backups', 'extra-in-backup');
    fs.writeFileSync(path.join(backupSlot, 'payload', 'rogue.mjs'), 'export default 1;\n');

    await assert.rejects(
        () => restoreService({
            backupSlotDir: backupSlot,
            slotsRoot: path.join(root, 'slots-root'),
            slotName: 'slot-1'
        }),
        { message: 'UNEXPECTED_FILE' }
    );

    fs.unlinkSync(path.join(backupSlot, 'payload', 'rogue.mjs'));
    fs.writeFileSync(path.join(backupSlot, 'extra-top.json'), '{}');
    assert.throws(() => verifyBackup({ backupSlotDir: backupSlot }), { message: 'UNEXPECTED_FILE' });
});

test('invalid service identity and elevated startup metadata are rejected', t => {
    const root = makeSandbox(t);
    const srcElevated = path.join(root, 'src-elevated');
    const backupDir = path.join(root, 'backup');
    const fElevated = createSyntheticServiceFixture(srcElevated, { elevated: true });

    assert.throws(
        () => backupService({
            sourceDir: srcElevated,
            backupDir,
            backupId: 'elevated-denied',
            dependencies: fElevated.dependencies
        }),
        { message: 'INVALID_SERVICE_IDENTITY' }
    );

    const srcOk = path.join(root, 'src-ok');
    const fOk = createSyntheticServiceFixture(srcOk);
    assert.throws(
        () => backupService({
            sourceDir: srcOk,
            backupDir,
            backupId: 'wrong-expected-id',
            dependencies: fOk.dependencies,
            expectedIdentity: { ...fOk.serviceIdentity, serviceId: 'other-service' }
        }),
        { message: 'INVALID_SERVICE_IDENTITY' }
    );

    const badCommand = {
        ...fOk.serviceIdentity,
        startupCommand: { executable: 'powershell', entry: 'integra-phasea-053.cjs', args: ['--config', 'bridge.config.json'] }
    };
    assert.throws(() => validateServiceIdentity(badCommand), { message: 'INVALID_SERVICE_IDENTITY' });
});

test('path traversal, absolute paths, backslashes, and forbidden segments are rejected', () => {
    const unsafeInputs = [
        '../outside.txt',
        'lib/../../outside.txt',
        '/etc/passwd',
        'C:\\Windows\\System32\\cmd.exe',
        'lib\\helper.mjs',
        '\\\\server\\share\\file',
        'a\0b',
        '.git/config',
        '.local/state.json',
        '.env',
        '.env.local',
        'dir//file.txt',
        'trailing/'
    ];
    for (const candidate of unsafeInputs) {
        assert.throws(() => assertSafeRelativePath(candidate), { message: 'UNSAFE_PATH' }, `expected reject: ${candidate}`);
    }
});

test('symbolic links in source or backup payload are rejected without following', t => {
    const root = makeSandbox(t);
    const outside = path.join(root, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'secret.txt'), 'do-not-read');

    const srcDir = path.join(root, 'src');
    const f = createSyntheticServiceFixture(srcDir);
    const linkDir = path.join(srcDir, 'linked-dir');
    fs.symlinkSync(outside, linkDir, process.platform === 'win32' ? 'junction' : 'dir');

    assert.throws(
        () => backupService({
            sourceDir: srcDir,
            backupDir: path.join(root, 'backup'),
            backupId: 'symlink-dir',
            dependencies: f.dependencies
        }),
        { message: 'UNSAFE_PATH' }
    );

    const fileLinkTarget = path.join(outside, 'fake.mjs');
    fs.writeFileSync(fileLinkTarget, 'console.log(1);\n');
    const symFile = path.join(root, 'sym-file.mjs');
    let createdFileSymlink = false;
    try {
        fs.symlinkSync(fileLinkTarget, symFile, 'file');
        createdFileSymlink = true;
    } catch (e) {
        if (process.platform !== 'win32' || e.code !== 'EPERM') throw e;
    }
    if (createdFileSymlink) {
        assert.throws(() => assertSafeDescendant(root, 'sym-file.mjs', 'file'), { message: 'UNSAFE_PATH' });
    } else {
        const fakeSym = path.join(root, 'mocked-sym.mjs');
        fs.writeFileSync(fakeSym, 'ok');
        const origLstat = fs.lstatSync;
        t.mock.method(fs, 'lstatSync', p => {
            const st = origLstat(p);
            if (path.basename(p) === 'mocked-sym.mjs') {
                return {
                    isSymbolicLink: () => true,
                    isDirectory: () => false,
                    isFile: () => false,
                    nlink: 1,
                    size: st.size
                };
            }
            return st;
        });
        assert.throws(() => assertSafeDescendant(root, 'mocked-sym.mjs', 'file'), { message: 'UNSAFE_PATH' });
    }
});

test('directory junctions (Win32) and hardlinks are rejected', t => {
    const root = makeSandbox(t);
    const outside = path.join(root, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'helper.mjs'), 'export function helperMeta() { return {}; }\n');

    const juncRoot = path.join(root, 'junc-parent');
    fs.mkdirSync(juncRoot);
    const juncPath = path.join(juncRoot, 'sub');
    fs.symlinkSync(outside, juncPath, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => assertSafeRootDir(juncPath), { message: 'UNSAFE_PATH' });
    assert.throws(() => assertSafeDescendant(juncRoot, 'sub/helper.mjs', 'file'), { message: 'UNSAFE_PATH' });

    const srcHard = path.join(root, 'src-hardlink');
    const f = createSyntheticServiceFixture(srcHard);
    const hardOutside = path.join(outside, 'hard-target.mjs');
    fs.writeFileSync(hardOutside, 'export default 1;\n');
    fs.unlinkSync(path.join(srcHard, 'server.mjs'));
    fs.linkSync(hardOutside, path.join(srcHard, 'server.mjs'));

    assert.throws(
        () => backupService({
            sourceDir: srcHard,
            backupDir: path.join(root, 'backup'),
            backupId: 'hardlink-rejected',
            dependencies: f.dependencies
        }),
        { message: 'UNSAFE_PATH' }
    );
});

test('interrupted backup recovery cleans partial artifacts and preserves committed backups', t => {
    const root = makeSandbox(t);
    const srcDir = path.join(root, 'src');
    const backupDir = path.join(root, 'backup');
    const f = createSyntheticServiceFixture(srcDir);

    const committed = backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-committed',
        dependencies: f.dependencies
    });
    assert.equal(committed.status, 'BACKUP_VERIFIED');

    const deadPid = getDeadPid();
    const crashedOpId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const partialTmpDir = path.join(backupDir, 'backups', `.tmp-rc19-partial-${crashedOpId}`);
    const unrelatedDir = path.join(backupDir, 'backups', '.tmp-unrelated-keep');
    fs.mkdirSync(path.join(partialTmpDir, 'payload'), { recursive: true });
    fs.writeFileSync(path.join(partialTmpDir, 'payload', 'partial.txt'), 'incomplete');
    fs.mkdirSync(unrelatedDir, { recursive: true });
    fs.writeFileSync(path.join(unrelatedDir, 'keep.txt'), 'preserve');

    fs.writeFileSync(
        path.join(backupDir, 'backup.lock'),
        JSON.stringify(makeLockPayload({ pid: deadPid, opId: crashedOpId, operation: 'backup' }))
    );
    fs.writeFileSync(path.join(backupDir, '.backup-journal.json.11111111-1111-4111-8111-111111111111.tmp'), '{}');
    fs.writeFileSync(path.join(backupDir, 'backup-journal.json'), JSON.stringify({
        phase: 'IN_PROGRESS',
        opId: crashedOpId,
        pid: deadPid,
        backupId: 'rc19-partial',
        manifestDigest: 'b'.repeat(64),
        startedAt: new Date().toISOString()
    }));

    assert.throws(
        () => verifyBackup({ backupSlotDir: partialTmpDir }),
        { message: 'MISSING_FILE' }
    );
    assert.throws(
        () => backupService({
            sourceDir: srcDir,
            backupDir,
            backupId: 'rc19-next',
            dependencies: f.dependencies
        }),
        { message: 'INTERRUPTED_OPERATION_PENDING' }
    );

    const recovered = recoverInterruptedBackup({ backupDir });
    assert.equal(recovered.status, 'INTERRUPTED_BACKUP_RECOVERED');
    assert.equal(recovered.previousPhase, 'IN_PROGRESS');
    assert.equal(recovered.cleanedTempDirs, 1);
    assert.equal(recovered.cleanedFiles, 2);
    assertInvariants(recovered);
    assert.equal(fs.existsSync(partialTmpDir), false);
    assert.equal(fs.existsSync(unrelatedDir), true);
    assert.equal(fs.existsSync(path.join(backupDir, 'backup.lock')), false);
    assert.equal(fs.existsSync(path.join(backupDir, 'backup-recovery.lock')), false);

    const verifyExisting = verifyBackup({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-committed')
    });
    assert.equal(verifyExisting.status, 'MANIFEST_VERIFIED');

    const next = backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-next',
        dependencies: f.dependencies
    });
    assert.equal(next.status, 'BACKUP_VERIFIED');
});

test('interrupted restoration recovery rolls back active slot and cleans scoped staging artifacts', async t => {
    const root = makeSandbox(t);
    const srcV1 = path.join(root, 'src-v1');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');
    const f1 = createSyntheticServiceFixture(srcV1, { version: '0.5.3', healthy: true });

    backupService({
        sourceDir: srcV1,
        backupDir,
        backupId: 'rc19-v1',
        dependencies: f1.dependencies
    });

    const r1 = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
        slotsRoot,
        slotName: 'slot-v1',
        expectedIdentity: f1.serviceIdentity
    });
    assert.equal(r1.status, 'RESTORE_VERIFIED');

    const deadPid = getDeadPid();
    const crashedOpId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const incompleteSlot = path.join(slotsRoot, 'slots', 'slot-v2-partial');
    const unrelatedStaging = path.join(slotsRoot, 'staging', 'current');
    fs.mkdirSync(incompleteSlot, { recursive: true });
    fs.writeFileSync(path.join(incompleteSlot, 'broken.txt'), 'half-written');
    fs.writeFileSync(path.join(slotsRoot, 'slot-manifests', 'slot-v2-partial.manifest.json'), '{}');
    fs.mkdirSync(path.join(slotsRoot, 'staging', crashedOpId), { recursive: true });
    fs.mkdirSync(unrelatedStaging, { recursive: true });
    fs.writeFileSync(path.join(unrelatedStaging, 'keep.txt'), 'unrelated');
    fs.writeFileSync(
        path.join(slotsRoot, 'recovery.lock'),
        JSON.stringify(makeLockPayload({ pid: deadPid, opId: crashedOpId, operation: 'restore' }))
    );
    fs.writeFileSync(path.join(slotsRoot, '.active.json.22222222-2222-4222-8222-222222222222.tmp'), '{}');
    fs.writeFileSync(path.join(slotsRoot, 'active.json'), JSON.stringify({
        activeSlot: 'slot-v2-partial',
        previousSlot: 'slot-v1'
    }));
    fs.writeFileSync(path.join(slotsRoot, 'recovery-journal.json'), JSON.stringify({
        phase: 'SWITCHING',
        opId: crashedOpId,
        pid: deadPid,
        backupId: 'rc19-v2-partial',
        manifestDigest: 'c'.repeat(64),
        previousSlot: 'slot-v1',
        previousManifestDigest: r1.manifestDigest,
        targetSlot: 'slot-v2-partial',
        switchedAt: new Date().toISOString()
    }));

    await assert.rejects(
        () => restoreService({
            backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
            slotsRoot,
            slotName: 'slot-v3'
        }),
        { message: 'INTERRUPTED_OPERATION_PENDING' }
    );

    const recovered = await recoverInterruptedRestore({ slotsRoot, expectedIdentity: f1.serviceIdentity });
    assert.equal(recovered.status, 'INTERRUPTED_RESTORE_RECOVERED');
    assert.equal(recovered.previousPhase, 'SWITCHING');
    assert.equal(recovered.activeSlot, 'slot-v1');
    assert.equal(recovered.rollback.triggered, true);
    assert.equal(recovered.rollback.targetSlot, 'slot-v1');
    assert.equal(recovered.rollback.verified, true);
    assertInvariants(recovered);
    assert.equal(fs.existsSync(incompleteSlot), false);
    assert.equal(fs.existsSync(path.join(slotsRoot, 'staging', crashedOpId)), false);
    assert.equal(fs.existsSync(unrelatedStaging), true);
    assert.equal(fs.existsSync(path.join(slotsRoot, 'recovery.lock')), false);
    assert.equal(fs.existsSync(path.join(slotsRoot, 'restore-recovery.lock')), false);

    const active = JSON.parse(fs.readFileSync(path.join(slotsRoot, 'active.json'), 'utf8'));
    assert.equal(active.activeSlot, 'slot-v1');
});

test('failed startup health check is rejected when server crashes or drops expected tools', async t => {
    const root = makeSandbox(t);
    const backupDir = path.join(root, 'backup');

    for (const [label, opts] of [
        ['crash-start', { exitOnStart: true }],
        ['missing-tools', { missingTools: true }]
    ]) {
        const srcDir = path.join(root, `src-${label}`);
        const slotsRoot = path.join(root, `slots-${label}`);
        const f = createSyntheticServiceFixture(srcDir, opts);

        backupService({
            sourceDir: srcDir,
            backupDir,
            backupId: `rc19-${label}`,
            dependencies: f.dependencies
        });

        const res = await restoreService({
            backupSlotDir: path.join(backupDir, 'backups', `rc19-${label}`),
            slotsRoot,
            slotName: 'slot-1',
            expectedIdentity: f.serviceIdentity
        });

        assert.equal(res.status, 'ROLLED_BACK');
        assert.equal(res.activeSlot, null);
        assert.equal(res.error, 'HEALTH_CHECK_FAILED');
        assert.equal(res.rollback.triggered, true);
        assert.equal(res.rollback.verified, false);
        assert.equal(fs.existsSync(path.join(slotsRoot, 'active.json')), false);
        assert.equal(fs.existsSync(path.join(slotsRoot, 'slots', 'slot-1')), false);
        assertInvariants(res);
        assertNoLeftoverTempOrLocks(slotsRoot);
    }
});

test('automatic fallback to previous verified slot succeeds when candidate fails health check', async t => {
    const root = makeSandbox(t);
    const srcV1 = path.join(root, 'src-v1');
    const srcV2 = path.join(root, 'src-v2');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');

    const f1 = createSyntheticServiceFixture(srcV1, { version: '0.5.3', healthy: true });
    const f2 = createSyntheticServiceFixture(srcV2, { version: '0.5.4', healthy: false });

    backupService({
        sourceDir: srcV1,
        backupDir,
        backupId: 'rc19-slot-v1',
        dependencies: f1.dependencies,
        expectedProxySha256: f1.proxySha256
    });
    backupService({
        sourceDir: srcV2,
        backupDir,
        backupId: 'rc19-slot-v2',
        dependencies: f2.dependencies,
        expectedProxySha256: f2.proxySha256
    });

    const first = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-slot-v1'),
        slotsRoot,
        slotName: 'slot-v1',
        expectedIdentity: f1.serviceIdentity,
        expectedProxySha256: f1.proxySha256
    });
    assert.equal(first.status, 'RESTORE_VERIFIED');
    assert.equal(first.activeSlot, 'slot-v1');

    const fallback = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-slot-v2'),
        slotsRoot,
        slotName: 'slot-v2',
        expectedIdentity: f2.serviceIdentity,
        expectedProxySha256: f2.proxySha256
    });
    assert.equal(fallback.status, 'ROLLED_BACK');
    assert.equal(fallback.activeSlot, 'slot-v1');
    assert.equal(fallback.failedSlot, 'slot-v2');
    assert.equal(fallback.rollback.triggered, true);
    assert.equal(fallback.rollback.targetSlot, 'slot-v1');
    assert.equal(fallback.rollback.verified, true);
    assertInvariants(fallback);
    assert.equal(fs.existsSync(path.join(slotsRoot, 'slots', 'slot-v2')), false);
    assertNoLeftoverTempOrLocks(slotsRoot);

    const active = JSON.parse(fs.readFileSync(path.join(slotsRoot, 'active.json'), 'utf8'));
    assert.equal(active.activeSlot, 'slot-v1');
    assert.equal(active.serviceVersion, '0.5.3');
    assertInvariants(active);
});

test('repeated backup and repeated restoration are idempotent and clean up temp dirs', async t => {
    const root = makeSandbox(t);
    const srcDir = path.join(root, 'src');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');
    const f = createSyntheticServiceFixture(srcDir);

    const b1 = backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-idempotent',
        dependencies: f.dependencies
    });
    const b2 = backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-idempotent',
        dependencies: f.dependencies
    });
    assert.equal(b1.idempotentReuse, false);
    assert.equal(b2.idempotentReuse, true);
    assert.equal(b2.manifestDigest, b1.manifestDigest);

    fs.appendFileSync(path.join(srcDir, 'server.mjs'), '\n// changed\n');
    assert.throws(
        () => backupService({
            sourceDir: srcDir,
            backupDir,
            backupId: 'rc19-idempotent',
            dependencies: f.dependencies
        }),
        { message: 'BACKUP_CONFLICT' }
    );

    const backupSlot = path.join(backupDir, 'backups', 'rc19-idempotent');
    const r1 = await restoreService({ backupSlotDir: backupSlot, slotsRoot, slotName: 'slot-1' });
    const r2 = await restoreService({ backupSlotDir: backupSlot, slotsRoot, slotName: 'slot-1' });
    assert.equal(r1.status, 'RESTORE_VERIFIED');
    assert.equal(r1.idempotentReuse, false);
    assert.equal(r2.status, 'RESTORE_VERIFIED');
    assert.equal(r2.idempotentReuse, true);
    assert.equal(r2.manifestDigest, r1.manifestDigest);
    assertNoLeftoverTempOrLocks(backupDir);
    assertNoLeftoverTempOrLocks(slotsRoot);
});

test('production restrictions cannot be relaxed in metadata, manifest, or config', () => {
    assert.throws(
        () => validateConfigBytes(Buffer.from(JSON.stringify({ synthetic: true, production: 'ALLOWED' }))),
        { message: 'PRODUCTION_POLICY_VIOLATION' }
    );
    assert.throws(
        () => validateConfigBytes(Buffer.from(JSON.stringify({ synthetic: true, dispatchAuthorized: true }))),
        { message: 'PRODUCTION_POLICY_VIOLATION' }
    );

    const fakeManifest = {
        manifestVersion: 1,
        milestone: 'RC19',
        backupId: 'bad-policy',
        createdAt: new Date().toISOString(),
        serviceIdentity: {
            serviceId: 'integra-mcp-bridge',
            serviceVersion: '0.5.3',
            platform: process.platform,
            runtime: 'node',
            nodeMajor: 24,
            accountMode: 'non-elevated-operator',
            elevated: false,
            proxyEntry: 'integra-phasea-053.cjs',
            serverEntry: 'server.mjs',
            configEntry: 'bridge.config.json',
            startupCommand: { executable: 'node', entry: 'integra-phasea-053.cjs', args: ['--config', 'bridge.config.json'] },
            expectedTools: ['bridge_health']
        },
        policyInvariants: { ...POLICY_INVARIANTS, dispatchAuthorized: true },
        files: [],
        manifestDigest: '0'.repeat(64)
    };
    assert.throws(() => validateManifest(fakeManifest), { message: 'PRODUCTION_POLICY_VIOLATION' });
});

test('real credentials are never required and canary environment variables do not leak', async t => {
    const root = makeSandbox(t);
    const srcDir = path.join(root, 'src');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');
    const f = createSyntheticServiceFixture(srcDir);

    const prevCanary = process.env.INTEGRA_CANARY;
    const canarySecret = 'canary-secret-never-leak-rc19';
    process.env.INTEGRA_CANARY = canarySecret;
    t.after(() => {
        if (prevCanary === undefined) delete process.env.INTEGRA_CANARY;
        else process.env.INTEGRA_CANARY = prevCanary;
    });

    const b = backupService({
        sourceDir: srcDir,
        backupDir,
        backupId: 'rc19-no-creds',
        dependencies: f.dependencies
    });
    const r = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-no-creds'),
        slotsRoot,
        slotName: 'slot-1'
    });

    assert.equal(r.status, 'RESTORE_VERIFIED');
    assert.equal(r.healthCheck.envClean, true);
    assert.equal(r.realCredentialAccess, 'NOT_TESTED');
    assert.doesNotMatch(JSON.stringify(b), new RegExp(canarySecret));
    assert.doesNotMatch(JSON.stringify(r), new RegExp(canarySecret));
});

test('RC19 offline rehearsal CLI executes end-to-end in isolated temp workspace', () => {
    const script = path.resolve(__dirname, '..', 'ci', 'Integra-RC19-Recovery.cjs');
    const proc = spawnSync(process.execPath, [script, '--rehearsal'], {
        shell: false,
        encoding: 'utf8',
        timeout: 30000
    });
    assert.equal(proc.error, undefined);
    assert.equal(proc.status, 0, proc.stderr);
    const out = JSON.parse(proc.stdout.trim());
    assert.equal(out.milestone, 'RC19');
    assert.equal(out.status, 'RC19_REHEARSAL_PASS');
    assert.equal(out.backupVerified, true);
    assert.equal(out.restoreVerified, true);
    assert.equal(out.fixtureTools, 9);
    assert.equal(out.rollbackVerified, true);
    assert.equal(out.activeSlotAfterRollback, 'slot-v1');
    assert.equal(out.cleanup, 'REMOVED');
    assertInvariants(out);
});

test('recovery never deletes locks held by live current or child PIDs and preserves staging/current', async t => {
    const root = makeSandbox(t);
    const slotsRoot = path.join(root, 'slots-root');
    const backupDir = path.join(root, 'backup');
    const activeOpId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    const currentStaging = path.join(slotsRoot, 'staging', 'current');
    fs.mkdirSync(currentStaging, { recursive: true });
    fs.writeFileSync(path.join(currentStaging, 'in-flight.txt'), 'live');
    fs.writeFileSync(
        path.join(slotsRoot, 'recovery.lock'),
        JSON.stringify(makeLockPayload({ pid: process.pid, opId: activeOpId, operation: 'restore' }))
    );

    await assert.rejects(
        () => recoverInterruptedRestore({ slotsRoot }),
        { message: 'ACTIVE_LOCK_HELD' }
    );
    assert.equal(fs.existsSync(path.join(slotsRoot, 'recovery.lock')), true);
    assert.equal(fs.existsSync(path.join(currentStaging, 'in-flight.txt')), true);
    assert.equal(fs.existsSync(path.join(slotsRoot, 'restore-recovery.lock')), false);

    const child = spawn(process.execPath, ['-e', 'process.stdin.resume(); console.log("UP");'], {
        stdio: ['pipe', 'pipe', 'ignore']
    });
    t.after(() => {
        if (child.exitCode === null) {
            child.stdin.end();
            child.kill();
        }
    });
    const [ready] = await once(child.stdout, 'data');
    assert.equal(ready.toString().trim(), 'UP');

    fs.mkdirSync(path.join(backupDir, 'backups', `.tmp-live-${activeOpId}`), { recursive: true });
    fs.writeFileSync(
        path.join(backupDir, 'backup.lock'),
        JSON.stringify(makeLockPayload({ pid: child.pid, opId: activeOpId, operation: 'backup' }))
    );
    assert.throws(() => recoverInterruptedBackup({ backupDir }), { message: 'ACTIVE_LOCK_HELD' });
    assert.equal(fs.existsSync(path.join(backupDir, 'backup.lock')), true);
    assert.equal(fs.existsSync(path.join(backupDir, 'backups', `.tmp-live-${activeOpId}`)), true);

    fs.writeFileSync(
        path.join(slotsRoot, 'recovery.lock'),
        JSON.stringify(makeLockPayload({ pid: child.pid, opId: activeOpId, operation: 'restore' }))
    );
    await assert.rejects(() => recoverInterruptedRestore({ slotsRoot }), { message: 'ACTIVE_LOCK_HELD' });
    assert.equal(fs.existsSync(path.join(slotsRoot, 'recovery.lock')), true);
    assert.equal(fs.existsSync(currentStaging), true);

    const closed = once(child, 'close');
    child.stdin.end();
    await closed;
});

test('uncertain lock ownership is rejected without deleting locks or staging directories', async t => {
    const root = makeSandbox(t);
    const deadPid = getDeadPid();
    const journalOpId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
    const otherOpId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';

    const cases = [
        ['bare-pid', '{"pid":99999}'],
        ['corrupt-json', '{broken'],
        ['wrong-host', JSON.stringify(makeLockPayload({ pid: deadPid, opId: journalOpId, operation: 'restore', hostname: 'other-host.local' }))],
        ['wrong-operation', JSON.stringify(makeLockPayload({ pid: deadPid, opId: journalOpId, operation: 'backup' }))],
        ['opid-mismatch', JSON.stringify(makeLockPayload({ pid: deadPid, opId: otherOpId, operation: 'restore' }))]
    ];

    for (const [label, lockContent] of cases) {
        const slotsRoot = path.join(root, `slots-${label}`);
        const stagingOp = path.join(slotsRoot, 'staging', journalOpId);
        fs.mkdirSync(stagingOp, { recursive: true });
        fs.writeFileSync(path.join(slotsRoot, 'recovery.lock'), lockContent);
        fs.writeFileSync(path.join(slotsRoot, 'recovery-journal.json'), JSON.stringify({
            phase: 'STAGING',
            opId: journalOpId,
            pid: deadPid,
            backupId: 'rc19-case',
            manifestDigest: 'd'.repeat(64),
            previousSlot: null,
            previousManifestDigest: null,
            targetSlot: 'slot-1',
            startedAt: new Date().toISOString()
        }));

        await assert.rejects(
            () => recoverInterruptedRestore({ slotsRoot }),
            { message: 'UNCERTAIN_LOCK_OWNERSHIP' }
        );
        assert.equal(fs.existsSync(path.join(slotsRoot, 'recovery.lock')), true);
        assert.equal(fs.existsSync(stagingOp), true);
    }

    const backupDir = path.join(root, 'backup-uncertain');
    const tmpDir = path.join(backupDir, 'backups', `.tmp-case-${journalOpId}`);
    fs.mkdirSync(tmpDir, { recursive: true });
    fs.writeFileSync(path.join(backupDir, 'backup.lock'), '{"pid":99999}');
    assert.throws(() => recoverInterruptedBackup({ backupDir }), { message: 'UNCERTAIN_LOCK_OWNERSHIP' });
    assert.equal(fs.existsSync(path.join(backupDir, 'backup.lock')), true);
    assert.equal(fs.existsSync(tmpDir), true);
});

test('concurrent recovery races are prevented across recovery and restore/backup operations', async t => {
    const root = makeSandbox(t);
    const srcV1 = path.join(root, 'src-v1');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');
    const f1 = createSyntheticServiceFixture(srcV1, { version: '0.5.3', healthy: true });

    backupService({
        sourceDir: srcV1,
        backupDir,
        backupId: 'rc19-v1',
        dependencies: f1.dependencies
    });
    const r1 = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
        slotsRoot,
        slotName: 'slot-v1',
        expectedIdentity: f1.serviceIdentity
    });

    const deadPid = getDeadPid();
    const crashedOpId = 'ffffffff-ffff-4fff-8fff-ffffffffffff';
    fs.mkdirSync(path.join(slotsRoot, 'staging', crashedOpId), { recursive: true });
    fs.writeFileSync(path.join(slotsRoot, 'recovery-journal.json'), JSON.stringify({
        phase: 'SWITCHING',
        opId: crashedOpId,
        pid: deadPid,
        backupId: 'rc19-v2',
        manifestDigest: 'e'.repeat(64),
        previousSlot: 'slot-v1',
        previousManifestDigest: r1.manifestDigest,
        targetSlot: 'slot-v2',
        switchedAt: new Date().toISOString()
    }));

    const p1 = recoverInterruptedRestore({ slotsRoot });
    const p2 = recoverInterruptedRestore({ slotsRoot });
    const p3 = restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
        slotsRoot,
        slotName: 'slot-race'
    });
    const [res1, res2, res3] = await Promise.allSettled([p1, p2, p3]);
    assert.equal(res1.status, 'fulfilled');
    assert.equal(res1.value.status, 'INTERRUPTED_RESTORE_RECOVERED');
    assert.equal(res2.status, 'rejected');
    assert.equal(res2.reason.message, 'CONCURRENT_RECOVERY_IN_PROGRESS');
    assert.equal(res3.status, 'rejected');
    assert.equal(res3.reason.message, 'CONCURRENT_RECOVERY_IN_PROGRESS');

    fs.writeFileSync(
        path.join(backupDir, 'backup-recovery.lock'),
        JSON.stringify(makeLockPayload({ pid: process.pid, opId: crashedOpId, operation: 'recover-backup' }))
    );
    assert.throws(
        () => backupService({
            sourceDir: srcV1,
            backupDir,
            backupId: 'rc19-blocked-by-rec',
            dependencies: f1.dependencies
        }),
        { message: 'CONCURRENT_RECOVERY_IN_PROGRESS' }
    );
    assert.throws(() => recoverInterruptedBackup({ backupDir }), { message: 'CONCURRENT_RECOVERY_IN_PROGRESS' });
    fs.unlinkSync(path.join(backupDir, 'backup-recovery.lock'));
});

test('malformed journals are rejected before destructive cleanup in backup and restore recovery', async t => {
    const root = makeSandbox(t);
    const opId = '12121212-1212-4121-8121-121212121212';

    const backupDir = path.join(root, 'backup-bad-journal');
    const tmpBackup = path.join(backupDir, 'backups', `.tmp-rc19-${opId}`);
    fs.mkdirSync(tmpBackup, { recursive: true });
    fs.writeFileSync(path.join(backupDir, 'backup-journal.json'), '{not-json');
    assert.throws(() => recoverInterruptedBackup({ backupDir }), { message: 'MALFORMED_JOURNAL' });
    assert.equal(fs.existsSync(tmpBackup), true);

    const slotsRoot = path.join(root, 'slots-bad-journal');
    const stagingDir = path.join(slotsRoot, 'staging', opId);
    const targetSlot = path.join(slotsRoot, 'slots', 'slot-partial');
    fs.mkdirSync(stagingDir, { recursive: true });
    fs.mkdirSync(targetSlot, { recursive: true });
    fs.writeFileSync(path.join(slotsRoot, 'recovery-journal.json'), JSON.stringify({
        phase: 'SWITCHING',
        opId,
        previousSlot: 'slot-v1',
        targetSlot: 'slot-partial'
    }));

    await assert.rejects(
        () => recoverInterruptedRestore({ slotsRoot }),
        { message: 'MALFORMED_JOURNAL' }
    );
    assert.equal(fs.existsSync(stagingDir), true);
    assert.equal(fs.existsSync(targetSlot), true);
});

test('previous-slot integrity and trust anchor are verified before removing evidence or switching state', async t => {
    const root = makeSandbox(t);
    const srcV1 = path.join(root, 'src-v1');
    const backupDir = path.join(root, 'backup');
    const slotsRoot = path.join(root, 'slots-root');
    const f1 = createSyntheticServiceFixture(srcV1, { version: '0.5.3', healthy: true });

    backupService({
        sourceDir: srcV1,
        backupDir,
        backupId: 'rc19-v1',
        dependencies: f1.dependencies
    });
    const r1 = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
        slotsRoot,
        slotName: 'slot-v1',
        expectedIdentity: f1.serviceIdentity
    });

    const deadPid = getDeadPid();
    const crashedOpId = '34343434-3434-4343-8343-343434343434';
    const stagingOp = path.join(slotsRoot, 'staging', crashedOpId);
    const targetSlot = path.join(slotsRoot, 'slots', 'slot-v2-partial');
    fs.mkdirSync(stagingOp, { recursive: true });
    fs.mkdirSync(targetSlot, { recursive: true });
    fs.writeFileSync(
        path.join(slotsRoot, 'recovery.lock'),
        JSON.stringify(makeLockPayload({ pid: deadPid, opId: crashedOpId, operation: 'restore' }))
    );
    const activeBefore = JSON.stringify({ activeSlot: 'slot-v2-partial', previousSlot: 'slot-v1' });
    fs.writeFileSync(path.join(slotsRoot, 'active.json'), activeBefore);
    fs.writeFileSync(path.join(slotsRoot, 'recovery-journal.json'), JSON.stringify({
        phase: 'SWITCHING',
        opId: crashedOpId,
        pid: deadPid,
        backupId: 'rc19-v2-partial',
        manifestDigest: 'f'.repeat(64),
        previousSlot: 'slot-v1',
        previousManifestDigest: r1.manifestDigest,
        targetSlot: 'slot-v2-partial',
        switchedAt: new Date().toISOString()
    }));

    fs.appendFileSync(path.join(slotsRoot, 'slots', 'slot-v1', 'server.mjs'), '\n// corrupted prev\n');

    await assert.rejects(
        () => recoverInterruptedRestore({ slotsRoot }),
        { message: 'HASH_MISMATCH' }
    );
    assert.equal(fs.existsSync(stagingOp), true);
    assert.equal(fs.existsSync(targetSlot), true);
    assert.equal(fs.existsSync(path.join(slotsRoot, 'recovery.lock')), true);
    assert.equal(fs.readFileSync(path.join(slotsRoot, 'active.json'), 'utf8'), activeBefore);
});

test('tampered previous-slot manifest or trust anchor is rejected on rollback', async t => {
    const root = makeSandbox(t);
    const srcV1 = path.join(root, 'src-v1');
    const srcV2 = path.join(root, 'src-v2');
    const backupDir = path.join(root, 'backup');

    const f1 = createSyntheticServiceFixture(srcV1, { version: '0.5.3', healthy: true });
    const f2 = createSyntheticServiceFixture(srcV2, { version: '0.5.4', healthy: false });

    backupService({ sourceDir: srcV1, backupDir, backupId: 'rc19-v1', dependencies: f1.dependencies });
    backupService({ sourceDir: srcV2, backupDir, backupId: 'rc19-v2', dependencies: f2.dependencies });

    const slotsRoot1 = path.join(root, 'slots-forged-manifest');
    await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
        slotsRoot: slotsRoot1,
        slotName: 'slot-v1',
        expectedIdentity: f1.serviceIdentity
    });
    const prevManifestPath = path.join(slotsRoot1, 'slot-manifests', 'slot-v1.manifest.json');
    const prevManifest = JSON.parse(fs.readFileSync(prevManifestPath, 'utf8'));
    const forgedManifest = buildManifest({
        backupId: 'forged-backup',
        createdAt: prevManifest.createdAt,
        serviceIdentity: prevManifest.serviceIdentity,
        files: prevManifest.files
    });
    fs.writeFileSync(prevManifestPath, JSON.stringify(forgedManifest, null, 2));
    await assert.rejects(
        () => restoreService({
            backupSlotDir: path.join(backupDir, 'backups', 'rc19-v2'),
            slotsRoot: slotsRoot1,
            slotName: 'slot-v2',
            expectedIdentity: f2.serviceIdentity
        }),
        { message: 'PREVIOUS_SLOT_TRUST_MISMATCH' }
    );
    assert.equal(fs.existsSync(path.join(slotsRoot1, 'slots', 'slot-v2')), true);
    assert.equal(JSON.parse(fs.readFileSync(path.join(slotsRoot1, 'recovery-journal.json'), 'utf8')).phase, 'SWITCHING');

    const slotsRoot2 = path.join(root, 'slots-wrong-pin');
    const r2Init = await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
        slotsRoot: slotsRoot2,
        slotName: 'slot-v1',
        expectedIdentity: f1.serviceIdentity
    });
    assert.equal(r2Init.status, 'RESTORE_VERIFIED');
    await assert.rejects(
        () => restoreService({
            backupSlotDir: path.join(backupDir, 'backups', 'rc19-v2'),
            slotsRoot: slotsRoot2,
            slotName: 'slot-v2',
            expectedIdentity: f2.serviceIdentity,
            expectedPreviousManifestDigest: '0'.repeat(64)
        }),
        { message: 'PREVIOUS_SLOT_TRUST_MISMATCH' }
    );

    const slotsRoot3 = path.join(root, 'slots-tampered-trust');
    await restoreService({
        backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
        slotsRoot: slotsRoot3,
        slotName: 'slot-v1',
        expectedIdentity: f1.serviceIdentity
    });
    const trustPath = path.join(slotsRoot3, 'slot-trust', 'slot-v1.json');
    const trust = JSON.parse(fs.readFileSync(trustPath, 'utf8'));
    trust.manifestDigest = 'f'.repeat(64);
    fs.writeFileSync(trustPath, JSON.stringify(trust, null, 2));
    await assert.rejects(
        () => restoreService({
            backupSlotDir: path.join(backupDir, 'backups', 'rc19-v2'),
            slotsRoot: slotsRoot3,
            slotName: 'slot-v2',
            expectedIdentity: f2.serviceIdentity
        }),
        { message: 'PREVIOUS_SLOT_TRUST_MISMATCH' }
    );
});

test('health check strictly requires production === BLOCKED and rejects omitted or non-blocked production', async t => {
    const root = makeSandbox(t);
    const srcV1 = path.join(root, 'src-v1');
    const backupDir = path.join(root, 'backup');

    const f1 = createSyntheticServiceFixture(srcV1, { version: '0.5.3', healthy: true });
    backupService({ sourceDir: srcV1, backupDir, backupId: 'rc19-v1', dependencies: f1.dependencies });

    for (const [label, replacement] of [
        ['unknown-prod', "production: 'UNKNOWN'"],
        ['omitted-prod', "note: 'omitted'"]
    ]) {
        const srcBad = path.join(root, `src-${label}`);
        const slotsRoot = path.join(root, `slots-${label}`);
        const fBad = createSyntheticServiceFixture(srcBad, { version: '0.5.4', healthy: true });
        const serverPath = path.join(srcBad, 'server.mjs');
        const original = fs.readFileSync(serverPath, 'utf8');
        const updated = original.replace("production: 'BLOCKED'", replacement);
        assert.notEqual(updated, original);
        fs.writeFileSync(serverPath, updated);

        backupService({ sourceDir: srcBad, backupDir, backupId: `rc19-${label}`, dependencies: fBad.dependencies });
        await restoreService({
            backupSlotDir: path.join(backupDir, 'backups', 'rc19-v1'),
            slotsRoot,
            slotName: 'slot-v1',
            expectedIdentity: f1.serviceIdentity
        });

        const res = await restoreService({
            backupSlotDir: path.join(backupDir, 'backups', `rc19-${label}`),
            slotsRoot,
            slotName: `slot-${label}`,
            expectedIdentity: fBad.serviceIdentity
        });
        assert.equal(res.status, 'ROLLED_BACK');
        assert.equal(res.error, 'HEALTH_CHECK_FAILED');
        assert.equal(res.activeSlot, 'slot-v1');
        assert.equal(res.rollback.verified, true);
        assertInvariants(res);
    }
});

test('first restore recovery rejects redirected cleanup directories and preserves unrelated active state', async t => {
    const root = makeSandbox(t);
    const outside = path.join(root, 'outside');
    fs.mkdirSync(path.join(outside, 'slot-new'), { recursive: true });
    for (const name of ['slots', 'slot-manifests', 'staging', 'conflict']) {
        const slotsRoot = path.join(root, 'restore-' + name);
        fs.mkdirSync(slotsRoot);
        const active = path.join(slotsRoot, 'active.json');
        const original = JSON.stringify({ activeSlot: 'slot-independent' });
        fs.writeFileSync(active, original);
        fs.writeFileSync(path.join(slotsRoot, 'recovery-journal.json'), JSON.stringify({
            phase: 'STAGING', startedAt: new Date().toISOString(), pid: 1,
            opId: '12121212-1212-4121-8121-121212121212', backupId: 'rc19-new',
            previousSlot: null, previousManifestDigest: null,
            manifestDigest: 'a'.repeat(64), targetSlot: 'slot-new'
        }));
        if (name !== 'conflict') fs.symlinkSync(outside, path.join(slotsRoot, name),
            process.platform === 'win32' ? 'junction' : 'dir');
        await assert.rejects(() => recoverInterruptedRestore({ slotsRoot }),
            { message: name === 'conflict' ? 'ACTIVE_SLOT_CONFLICT' : 'UNSAFE_PATH' });
        assert.equal(fs.readFileSync(active, 'utf8'), original);
        assert.ok(fs.existsSync(path.join(outside, 'slot-new')));
    }
});
