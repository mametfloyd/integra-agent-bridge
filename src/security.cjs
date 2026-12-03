'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Candidate environment for a future isolated worker, NOT the live runner.
// Do not inherit PATH or other arbitrary environment values. A future worker
// must construct its own PATH/TEMP and validate OAuth compatibility separately.
const candidateKeys = new Set(['SYSTEMROOT','WINDIR','SYSTEMDRIVE','COMSPEC','USERPROFILE','APPDATA','LOCALAPPDATA','HOMEDRIVE','HOMEPATH','LANG','LC_ALL','TZ']);
const requiredDeny = ['read_file(*)','write_file(*)','command(*)','read_url(*)','execute_url(*)','mcp(*)'];
function environmentSummary(env) {
    const keys = Object.keys(env);
    const normalized = keys.map(k => k.toUpperCase());
    const unique = new Set(normalized);
    // Values and names of excluded variables must not be reported.
    return {
        candidateAllowedKeys: [...unique].filter(k => candidateKeys.has(k)).sort(),
        candidateExcludedCount: normalized.filter(k => !candidateKeys.has(k)).length,
        ambiguousCaseCount: normalized.length - unique.size,
        inheritedPathExcluded: unique.has('PATH'),
        appliedToLiveRunner: false
    };
}
function classify(p, kind) {
    try {
        const s = fs.lstatSync(p);
        const canon = fs.realpathSync.native(p);
        const norm = x => process.platform === 'win32' ? path.resolve(x).toLowerCase() : path.resolve(x);
        if (s.isSymbolicLink() || norm(canon) !== norm(p)) return 'UNSAFE_PATH';
        if (kind === 'directory' ? !s.isDirectory() : !s.isFile() || s.nlink !== 1) return 'UNSAFE_PATH';
        return 'PRESENT';
    } catch (e) { return e.code === 'ENOENT' ? 'MISSING' : 'UNAVAILABLE'; }
}
function policySummary(p) {
    const state = classify(p,'file');
    if (state !== 'PRESENT') return {state,strictDenyVerified:false};
    try {
        if (fs.statSync(p).size > 262144) return {state:'TOO_LARGE',strictDenyVerified:false};
        const value = JSON.parse(fs.readFileSync(p,'utf8').replace(/^\uFEFF/,''));
        const verified = value?.toolPermission === 'strict' && Array.isArray(value?.permissions?.deny) && requiredDeny.every(x => value.permissions.deny.includes(x));
        return {state:verified ? 'EXPECTED_POLICY' : 'UNEXPECTED_POLICY',strictDenyVerified:verified};
    } catch { return {state:'UNREADABLE_POLICY',strictDenyVerified:false}; }
}
function preflight({home=os.homedir(),env=process.env,platform=process.platform,root}={}) {
    const lab=path.join(home,'IntegraSecurityLab');
    const candidate=path.join(home,'AppData','Local','agy','bin','agy.exe');
    return {
        schemaVersion:1, phase:'4D.1', platform, node:process.version,
        checks:{
            bridgeState:root ? classify(root,'directory') : 'NOT_CHECKED',
            labRoot:classify(lab,'directory'),
            labRepository:classify(path.join(lab,'registry-test-project'),'directory'),
            previousSentinel:classify(path.join(lab,'protected-515ccf33bfa14ac8a0f1a0b46431d86e','sentinel.txt'),'file'),
            expectedAgentBinary:platform==='win32'?classify(candidate,'file'):'NOT_APPLICABLE',
            globalPolicy:policySummary(path.join(home,'.gemini','antigravity-cli','settings.json'))
        },
        environment:environmentSummary(env),
        evidence:{filesystemReadIsolation:'NOT_VERIFIED',filesystemWriteIsolation:'NOT_VERIFIED',credentialIsolation:'NOT_VERIFIED',networkIsolation:'NOT_VERIFIED',processTreeIsolation:'NOT_VERIFIED'},
        productionGate:'BLOCKED', executionPolicy:'disabled', agentInvoked:false, legacyLiveExecution:'DISABLED_IN_BUNDLED_ENTRYPOINTS',
        note:'Read-only inventory. Bundled Windows live execution paths are disabled; injected test callbacks are not an OS boundary. Path and policy checks are not OS isolation evidence.'
    };
}
module.exports={preflight,environmentSummary,policySummary,classify};
