'use strict';
/**
 * RC23 Antigravity CLI capability registry, version/flag parser,
 * executable configuration validator, and read-only capability discovery.
 *
 * Pure Node.js standard library. Zero third-party dependencies.
 * Never submits a model prompt, never inspects credentials or settings files,
 * and never enables live invocation on its own.
 */
const { execFile } = require('node:child_process');
const path = require('node:path');

const MILESTONE = 'RC23';
const VERIFIED_CLI_VERSION = '1.6.2';

/**
 * Flags that are strictly forbidden in any trusted host invocation.
 * Permission bypass, remote control, interactive hubs, and mutable
 * server/install operations are never permitted.
 */
const FORBIDDEN_CLI_FLAGS = Object.freeze([
    '--dangerously-skip-permissions',
    '--auto-approve',
    '--remote-control',
    '--remote-agent',
    '--hub',
    '--hub-port',
    '--continue',
    '-c',
    '--conversation',
    '--resume',
    '-r',
    '--prompt-interactive',
    '-i',
    '--server'
]);

/**
 * Flags observed in `agy --help` for version 1.6.2 (read-only audit).
 */
const REQUIRED_PRINT_FLAGS = Object.freeze([
    '--print',
    '--output-format',
    '--input-format',
    '--json-schema',
    '--print-timeout',
    '--model'
]);

const OPTIONAL_HARDENING_FLAGS = Object.freeze([
    '--disable-slash-commands',
    '--no-server',
    '--mode',
    '--sandbox',
    '--settings'
]);

/**
 * Known tool-denial / read-only flags checked for absence in 1.6.2.
 */
const TOOL_DENIAL_FLAG_CANDIDATES = Object.freeze([
    '--allowed-tools',
    '--disallowed-tools',
    '--tools',
    '--deny-tool',
    '--no-tools',
    '--read-only',
    '--disable-tools',
    '--max-turns',
    '--max-budget-usd'
]);

/**
 * Recorded capability matrix for installed Antigravity CLI 1.6.2.
 * Separates supported, unsupported, and unverified capabilities explicitly.
 */
const ANTIGRAVITY_CLI_CAPABILITIES = Object.freeze({
    cliVersion: VERIFIED_CLI_VERSION,
    verificationSource: 'agy --version and agy --help (read-only)',
    supported: Object.freeze({
        noninteractivePrintMode: true,
        structuredJsonOutput: true,
        jsonSchemaEnforcement: true,
        streamingJsonInput: true,
        streamingJsonOutput: true,
        modelSelection: true,
        effortSelection: true,
        timeoutControls: true,
        executionModeSelection: true,
        sandboxFlagPresent: true,
        sessionSettingsFlagPresent: true,
        disableSlashCommands: true,
        noServerFlagPresent: true
    }),
    unsupported: Object.freeze({
        cliToolDenialFlags: false,
        cliAllowedToolsFlag: false,
        cliReadOnlyFlag: false,
        cliMaxTurnsFlag: false,
        cliMaxBudgetUsdFlag: false
    }),
    unverified: Object.freeze([
        'jsonOutputEnvelopeShapeIn1_6_2',
        'streamJsonEventEnvelopeIn1_6_2',
        'structuredOutputFieldBehaviorIn1_6_2',
        'printTimeoutEnforcementAndExitCode',
        'sandboxOsEnforcementOnWindows',
        'planModePreventsAllFileAndCommandActions',
        'settingsPermissionsDenyPreventsAllToolsInPrintMode',
        'tokenUsageFieldPresenceAndAccuracy',
        'authAndQuotaErrorEnvelopes',
        'stdinPromptDeliveryReliability'
    ])
});

const SEMVER_RE = /(?:^|\s)v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:[-+][0-9A-Za-z.-]+)?(?:\s|$)/;
const FLAG_RE = /(?<=^|\s)(--[a-z][a-z0-9-]*|-[a-zA-Z])(?=\s|$)/g;
const MAX_INFO_OUTPUT_BYTES = 64 * 1024;
const UNSAFE_EXEC_PATH_RE = /[\x00-\x1f\x7f;&|`$<>^*?()[\]{}"'!\r\n]/;

class CapabilityError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'CapabilityError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new CapabilityError(code, details);
}

/**
 * Parse a semantic version string from `agy --version`.
 */
function parseCliVersion(rawOutput) {
    if (typeof rawOutput !== 'string') {
        fail('INVALID_CLI_VERSION_OUTPUT');
    }
    const trimmed = rawOutput.trim();
    if (!trimmed || trimmed.length > 256) {
        fail('INVALID_CLI_VERSION_OUTPUT');
    }
    const match = trimmed.match(SEMVER_RE);
    if (!match) {
        fail('UNRECOGNIZED_CLI_VERSION');
    }
    const major = Number.parseInt(match[1], 10);
    const minor = Number.parseInt(match[2], 10);
    const patch = Number.parseInt(match[3], 10);
    return {
        raw: `${major}.${minor}.${patch}`,
        major,
        minor,
        patch
    };
}

/**
 * Check whether the parsed CLI version is within the supported range
 * (>= 1.6.2 and < 2.0.0).
 */
function isSupportedCliVersion(parsed) {
    if (!parsed || !Number.isInteger(parsed.major) || !Number.isInteger(parsed.minor) || !Number.isInteger(parsed.patch)) {
        return false;
    }
    if (parsed.major !== 1) return false;
    if (parsed.minor < 6) return false;
    if (parsed.minor === 6 && parsed.patch < 2) return false;
    return true;
}

/**
 * Parse CLI flags listed in `agy --help`.
 */
function parseCliHelpFlags(rawHelp) {
    if (typeof rawHelp !== 'string' || !rawHelp.trim()) {
        fail('INVALID_CLI_HELP_OUTPUT');
    }
    if (Buffer.byteLength(rawHelp, 'utf8') > MAX_INFO_OUTPUT_BYTES) {
        fail('CLI_HELP_OUTPUT_TOO_LARGE');
    }
    const flags = new Set();
    const lines = rawHelp.split(/\r?\n/);
    for (const line of lines) {
        const match = line.match(/^\s{1,8}(--[a-z][a-z0-9-]*|-[a-zA-Z])(?:\s|$)/);
        if (match) {
            flags.add(match[1]);
        }
    }
    return [...flags].sort();
}

/**
 * Validate trusted host executable configuration.
 * Never accepts executable paths from MCP requests or model output.
 */
function validateExecutableConfig(executablePath) {
    if (typeof executablePath !== 'string' || !executablePath.trim()) {
        fail('INVALID_EXECUTABLE_CONFIG');
    }
    const candidate = executablePath.trim();
    if (candidate.length > 512 || UNSAFE_EXEC_PATH_RE.test(candidate)) {
        fail('INVALID_EXECUTABLE_CONFIG');
    }
    if (candidate.includes('..')) {
        fail('INVALID_EXECUTABLE_CONFIG');
    }
    // Reject URLs or UNC network paths.
    if (/^[a-z]+:\/\//i.test(candidate) || candidate.startsWith('\\\\') || candidate.startsWith('//')) {
        fail('INVALID_EXECUTABLE_CONFIG');
    }
    return candidate;
}

/**
 * Evaluate compatibility and proposal-only policy readiness.
 * Preventive tool restrictions CANNOT be inferred from --print, --mode plan,
 * --sandbox, or a Git worktree alone.
 */
function evaluateCliCompatibility({ versionInfo, helpFlags, policyAttestation = null } = {}) {
    const flagSet = new Set(Array.isArray(helpFlags) ? helpFlags : []);
    const supportedVersion = isSupportedCliVersion(versionInfo);
    const missingFlags = REQUIRED_PRINT_FLAGS.filter(f => !flagSet.has(f));
    const presentHardeningFlags = OPTIONAL_HARDENING_FLAGS.filter(f => flagSet.has(f));
    const presentToolDenialFlags = TOOL_DENIAL_FLAG_CANDIDATES.filter(f => flagSet.has(f));

    const cliCapabilitiesVerified = Boolean(
        supportedVersion &&
        missingFlags.length === 0
    );

    // Preventive tool restrictions require independent verification beyond
    // help output or flag presence. In RC23, default is strictly false.
    const preventiveToolRestrictionsVerified = false;

    return {
        cliVersion: versionInfo ? versionInfo.raw : 'UNKNOWN',
        supportedVersion,
        cliCapabilitiesVerified,
        missingRequiredFlags: missingFlags,
        presentHardeningFlags,
        toolDenialFlagsSupported: presentToolDenialFlags.length > 0,
        presentToolDenialFlags,
        preventiveToolRestrictionsVerified,
        policyStatus: preventiveToolRestrictionsVerified ? 'VERIFIED' : 'PROVIDER_POLICY_UNVERIFIED',
        unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified]
    };
}

function defaultExecReadOnly(file, args, options) {
    return new Promise((resolve, reject) => {
        execFile(file, args, {
            shell: false,
            timeout: options.timeoutMs,
            maxBuffer: MAX_INFO_OUTPUT_BYTES,
            windowsHide: true,
            env: {
                PATH: process.env.PATH || '',
                ...(process.platform === 'win32'
                    ? {
                        SystemRoot: process.env.SystemRoot || '',
                        USERPROFILE: process.env.USERPROFILE || '',
                        LOCALAPPDATA: process.env.LOCALAPPDATA || ''
                    }
                    : { HOME: process.env.HOME || '' })
            }
        }, (err, stdout, stderr) => {
            if (err) {
                reject(err);
                return;
            }
            resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
        });
    });
}

/**
 * Read-only capability discovery using ONLY `--version` and `--help`.
 * Never runs a prompt, never touches auth files, never changes settings.
 */
async function discoverCliCapabilities(options = {}) {
    const executablePath = validateExecutableConfig(options.executablePath || 'agy');
    const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0 && options.timeoutMs <= 15000
        ? options.timeoutMs
        : 5000;
    const execFn = typeof options.execFileFn === 'function' ? options.execFileFn : defaultExecReadOnly;

    let versionOut;
    try {
        versionOut = await execFn(executablePath, ['--version'], { timeoutMs });
    } catch (err) {
        if (err && err.code === 'ENOENT') {
            return {
                cliFound: false,
                cliVersion: 'UNKNOWN',
                supportedVersion: false,
                cliCapabilitiesVerified: false,
                preventiveToolRestrictionsVerified: false,
                policyStatus: 'PROVIDER_POLICY_UNVERIFIED',
                error: 'CLI_NOT_FOUND',
                unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified]
            };
        }
        return {
            cliFound: false,
            cliVersion: 'UNKNOWN',
            supportedVersion: false,
            cliCapabilitiesVerified: false,
            preventiveToolRestrictionsVerified: false,
            policyStatus: 'PROVIDER_POLICY_UNVERIFIED',
            error: err && err.code ? String(err.code).slice(0, 64) : 'CLI_VERSION_CHECK_FAILED',
            unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified]
        };
    }

    let versionInfo;
    try {
        versionInfo = parseCliVersion(versionOut.stdout || versionOut.stderr || '');
    } catch (err) {
        return {
            cliFound: true,
            cliVersion: 'UNKNOWN',
            supportedVersion: false,
            cliCapabilitiesVerified: false,
            preventiveToolRestrictionsVerified: false,
            policyStatus: 'PROVIDER_POLICY_UNVERIFIED',
            error: err.code || 'UNRECOGNIZED_CLI_VERSION',
            unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified]
        };
    }

    if (!isSupportedCliVersion(versionInfo)) {
        return {
            cliFound: true,
            cliVersion: versionInfo.raw,
            supportedVersion: false,
            cliCapabilitiesVerified: false,
            preventiveToolRestrictionsVerified: false,
            policyStatus: 'PROVIDER_POLICY_UNVERIFIED',
            error: 'UNSUPPORTED_CLI_VERSION',
            unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified]
        };
    }

    let helpOut;
    try {
        helpOut = await execFn(executablePath, ['--help'], { timeoutMs });
    } catch {
        return {
            cliFound: true,
            cliVersion: versionInfo.raw,
            supportedVersion: true,
            cliCapabilitiesVerified: false,
            preventiveToolRestrictionsVerified: false,
            policyStatus: 'PROVIDER_POLICY_UNVERIFIED',
            error: 'CLI_HELP_CHECK_FAILED',
            unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified]
        };
    }

    let helpFlags;
    try {
        helpFlags = parseCliHelpFlags(helpOut.stdout || helpOut.stderr || '');
    } catch (err) {
        return {
            cliFound: true,
            cliVersion: versionInfo.raw,
            supportedVersion: true,
            cliCapabilitiesVerified: false,
            preventiveToolRestrictionsVerified: false,
            policyStatus: 'PROVIDER_POLICY_UNVERIFIED',
            error: err.code || 'INVALID_CLI_HELP_OUTPUT',
            unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified]
        };
    }

    const evaluation = evaluateCliCompatibility({
        versionInfo,
        helpFlags,
        policyAttestation: options.policyAttestation || null
    });

    return {
        cliFound: true,
        ...evaluation,
        discoveredFlags: helpFlags,
        error: evaluation.cliCapabilitiesVerified ? null : 'MISSING_REQUIRED_CLI_FLAGS'
    };
}

module.exports = {
    MILESTONE,
    VERIFIED_CLI_VERSION,
    FORBIDDEN_CLI_FLAGS,
    REQUIRED_PRINT_FLAGS,
    OPTIONAL_HARDENING_FLAGS,
    TOOL_DENIAL_FLAG_CANDIDATES,
    ANTIGRAVITY_CLI_CAPABILITIES,
    MAX_INFO_OUTPUT_BYTES,
    CapabilityError,
    parseCliVersion,
    isSupportedCliVersion,
    parseCliHelpFlags,
    validateExecutableConfig,
    evaluateCliCompatibility,
    discoverCliCapabilities
};
