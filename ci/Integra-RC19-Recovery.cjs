'use strict';
/**
 * RC19 offline service recovery rehearsal and manifest verifier.
 * Operates strictly on isolated synthetic directories or explicit backup paths.
 * Never modifies active host installations, real credentials, or live dispatch.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
    MILESTONE,
    POLICY_INVARIANTS,
    sha256,
    backupService,
    verifyBackup,
    restoreService
} = require('../src/service-recovery.cjs');

const PROXY_TOOLS = [
    'create_integra_draft',
    'create_integra_multidraft',
    'integra_text_repair',
    'integra_verify_audited'
];

const SERVER_TOOLS = [
    'bridge_health',
    'submit_review',
    'get_task_status',
    'get_task_result',
    'cancel_task'
];

const EXPECTED_TOOLS = [...PROXY_TOOLS, ...SERVER_TOOLS];

function buildSyntheticProxySource() {
    return `'use strict';
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');
const { once } = require('node:events');
const { createInterface } = require('node:readline');

const cfgIdx = process.argv.indexOf('--config');
if (cfgIdx === -1 || !process.argv[cfgIdx + 1]) process.exit(2);
const cfg = JSON.parse(fs.readFileSync(process.argv[cfgIdx + 1], 'utf8'));
if (!cfg || cfg.synthetic !== true || cfg.production !== 'BLOCKED') process.exit(2);

const proxyTools = ${JSON.stringify(PROXY_TOOLS)}.map(name => ({ name }));
const serverPath = path.join(__dirname, 'server.mjs');
const child = cp.spawn(process.execPath, [serverPath], {
    cwd: __dirname,
    env: process.env,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe']
});
child.stdin.on('error', () => {});
const childExited = once(child, 'close');
const childLines = createInterface({ input: child.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();

async function forward(msg) {
    child.stdin.write(JSON.stringify(msg) + '\\n');
    const { value, done } = await childLines.next();
    if (done) throw Error('SERVER_EOF');
    return JSON.parse(value);
}

(async () => {
    for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.method === 'notifications/initialized') {
            child.stdin.write(JSON.stringify(msg) + '\\n');
            continue;
        }
        const reply = await forward(msg);
        if (msg.method === 'tools/list' && reply.result && Array.isArray(reply.result.tools)) {
            const seen = new Set(reply.result.tools.map(t => t.name));
            for (const tool of proxyTools) {
                if (!seen.has(tool.name)) reply.result.tools.push(tool);
            }
        }
        process.stdout.write(JSON.stringify(reply) + '\\n');
    }
    child.stdin.end();
    const [code] = await childExited;
    process.exitCode = code === null ? 1 : code;
})().catch(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    process.exitCode = 2;
});
`;
}

function buildSyntheticServerSource({ version = '0.5.3', healthy = true, missingTools = false, exitOnStart = false } = {}) {
    if (exitOnStart) {
        return `process.exit(3);\n`;
    }
    const tools = missingTools ? ['bridge_health'] : SERVER_TOOLS;
    return `import { createInterface } from 'node:readline';
import { helperMeta } from './lib/helper.mjs';

const meta = helperMeta();
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    if (!line) continue;
    const m = JSON.parse(line);
    if (m.method === 'notifications/initialized') continue;
    let result;
    if (m.method === 'initialize') {
        result = {
            protocolVersion: '2025-03-26',
            capabilities: { tools: {} },
            serverInfo: { name: 'integra-synthetic-server', version: ${JSON.stringify(version)} }
        };
    } else if (m.method === 'tools/list') {
        result = { tools: ${JSON.stringify(tools)}.map(name => ({ name })) };
    } else if (m.method === 'tools/call' && m.params && m.params.name === 'bridge_health') {
        result = {
            content: [{
                type: 'text',
                text: JSON.stringify({
                    synthetic: ${healthy ? 'true' : 'false'},
                    nonce: m.params.arguments && m.params.arguments.nonce,
                    envClean: !Object.hasOwn(process.env, 'INTEGRA_CANARY'),
                    helperLoaded: meta.ready === true,
                    production: 'BLOCKED'
                })
            }]
        };
    } else {
        process.exit(2);
    }
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n');
}
`;
}

function createSyntheticServiceFixture(dir, options = {}) {
    const {
        version = '0.5.3',
        healthy = true,
        missingTools = false,
        exitOnStart = false,
        elevated = false,
        platform = process.platform,
        serviceId = 'integra-mcp-bridge',
        includeServer = true,
        includeConfig = true,
        extraConfig = {}
    } = options;

    fs.mkdirSync(path.join(dir, 'lib'), { recursive: true });
    const proxyCode = buildSyntheticProxySource();
    fs.writeFileSync(path.join(dir, 'integra-phasea-053.cjs'), proxyCode, { mode: 0o600 });
    fs.writeFileSync(
        path.join(dir, 'lib', 'helper.mjs'),
        'export function helperMeta() { return { ready: true, mode: "synthetic" }; }\n',
        { mode: 0o600 }
    );
    if (includeServer) {
        fs.writeFileSync(
            path.join(dir, 'server.mjs'),
            buildSyntheticServerSource({ version, healthy, missingTools, exitOnStart }),
            { mode: 0o600 }
        );
    }
    if (includeConfig) {
        const cfg = {
            synthetic: true,
            serviceId,
            serviceVersion: version,
            token: 'protected://vault/integra/synthetic-bridge-token',
            oauth: {
                clientSecret: {
                    protectedRef: 'integra/synthetic-oauth-secret',
                    required: false
                }
            },
            production: 'BLOCKED',
            dispatchAuthorized: false,
            ...extraConfig
        };
        fs.writeFileSync(path.join(dir, 'bridge.config.json'), JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });
    }

    const serviceIdentity = {
        serviceId,
        serviceVersion: version,
        platform,
        runtime: 'node',
        nodeMajor: Number(process.versions.node.split('.')[0]),
        accountMode: 'non-elevated-operator',
        elevated,
        proxyEntry: 'integra-phasea-053.cjs',
        serverEntry: 'server.mjs',
        configEntry: 'bridge.config.json',
        startupCommand: {
            executable: 'node',
            entry: 'integra-phasea-053.cjs',
            args: ['--config', 'bridge.config.json']
        },
        expectedTools: EXPECTED_TOOLS
    };

    const metadata = {
        serviceIdentity,
        policyInvariants: { ...POLICY_INVARIANTS }
    };
    fs.writeFileSync(path.join(dir, 'service.meta.json'), JSON.stringify(metadata, null, 2) + '\n', { mode: 0o600 });

    return {
        serviceIdentity,
        proxySha256: sha256(Buffer.from(proxyCode, 'utf8')),
        dependencies: ['lib/helper.mjs']
    };
}

const {
    verifyIsolationEvidence,
    ISOLATION_POLICY_INVARIANTS
} = require('../src/execution-isolation.cjs');

async function runRehearsal(options = {}) {
    const {
        isolationEvidence = null,
        isolationVerifyOptions = {},
        requireIsolation = false
    } = options || {};
    let isolationResult = null;
    if (requireIsolation || isolationEvidence !== null) {
        isolationResult = verifyIsolationEvidence(isolationEvidence, isolationVerifyOptions);
    }
    const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc19-rehearsal-')));
    const prevCanary = process.env.INTEGRA_CANARY;
    try {
        process.env.INTEGRA_CANARY = 'rc19-synthetic-canary';
        const srcV1 = path.join(root, 'src-v1');
        const srcV2Bad = path.join(root, 'src-v2-bad');
        const backupRoot = path.join(root, 'backups');
        const slotsRoot = path.join(root, 'slots-root');

        const f1 = createSyntheticServiceFixture(srcV1, { version: '0.5.3', healthy: true });
        const f2 = createSyntheticServiceFixture(srcV2Bad, { version: '0.5.4', healthy: false });

        const b1 = backupService({
            sourceDir: srcV1,
            backupDir: backupRoot,
            backupId: 'rc19-v1',
            dependencies: f1.dependencies,
            expectedIdentity: f1.serviceIdentity,
            expectedProxySha256: f1.proxySha256
        });

        const b2 = backupService({
            sourceDir: srcV2Bad,
            backupDir: backupRoot,
            backupId: 'rc19-v2-bad',
            dependencies: f2.dependencies,
            expectedIdentity: f2.serviceIdentity,
            expectedProxySha256: f2.proxySha256
        });

        const r1 = await restoreService({
            backupSlotDir: path.join(backupRoot, 'backups', 'rc19-v1'),
            slotsRoot,
            slotName: 'slot-v1',
            expectedIdentity: f1.serviceIdentity,
            expectedProxySha256: f1.proxySha256
        });

        const r2 = await restoreService({
            backupSlotDir: path.join(backupRoot, 'backups', 'rc19-v2-bad'),
            slotsRoot,
            slotName: 'slot-v2-bad',
            expectedIdentity: f2.serviceIdentity,
            expectedProxySha256: f2.proxySha256
        });

        if (b1.status !== 'BACKUP_VERIFIED' || b2.status !== 'BACKUP_VERIFIED') {
            throw Error('REHEARSAL_BACKUP_FAILED');
        }
        if (r1.status !== 'RESTORE_VERIFIED' || r1.healthCheck.toolCount !== 9) {
            throw Error('REHEARSAL_RESTORE_FAILED');
        }
        if (r2.status !== 'ROLLED_BACK' || r2.activeSlot !== 'slot-v1' || r2.rollback.verified !== true) {
            throw Error('REHEARSAL_ROLLBACK_FAILED');
        }

        const result = {
            milestone: MILESTONE,
            status: 'RC19_REHEARSAL_PASS',
            backupVerified: true,
            restoreVerified: true,
            fixtureTools: r1.healthCheck.toolCount,
            rollbackVerified: r2.rollback.verified,
            activeSlotAfterRollback: r2.activeSlot,
            cleanup: 'REMOVED',
            ...POLICY_INVARIANTS
        };
        if (isolationResult !== null) {
            result.isolationVerified = false;
            result.syntheticPolicyChecked = true;
            result.isolationEvidenceId = isolationResult.evidenceId;
            result.isolationNetworkVerdict = isolationResult.networkVerdict;
            result.liveAgent = ISOLATION_POLICY_INVARIANTS.liveAgent;
        }
        return result;
    } finally {
        if (prevCanary === undefined) delete process.env.INTEGRA_CANARY;
        else process.env.INTEGRA_CANARY = prevCanary;
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
    }
}

async function main() {
    const args = process.argv.slice(2);
    if (args.length === 1 && args[0] === '--rehearsal') {
        const result = await runRehearsal();
        console.log(JSON.stringify(result));
        return;
    }
    if (args.length === 1 && args[0] === '--rehearsal-require-isolation') {
        await runRehearsal({ requireIsolation: true });
        return;
    }
    if (args.length === 2 && args[0] === 'verify-backup') {
        const result = verifyBackup({ backupSlotDir: path.resolve(args[1]) });
        console.log(JSON.stringify(result));
        return;
    }
    throw Error('Usage: node ci/Integra-RC19-Recovery.cjs --rehearsal | verify-backup <backupSlotDir>');
}

if (require.main === module) {
    main().catch(err => {
        console.error(JSON.stringify({
            milestone: MILESTONE,
            status: 'FAILED',
            error: err.code || err.message,
            ...POLICY_INVARIANTS
        }));
        process.exitCode = 1;
    });
}

module.exports = {
    PROXY_TOOLS,
    SERVER_TOOLS,
    EXPECTED_TOOLS,
    createSyntheticServiceFixture,
    runRehearsal
};
