'use strict';
/**
 * RC22 MCP stdio JSON-RPC 2.0 transport and proxy server.
 *
 * Pure Node.js standard library. Zero third-party dependencies.
 * - Safe newline-delimited message framing with bounded message size.
 * - Strict JSON-RPC 2.0 validation and unsafe-key rejection.
 * - Supports: initialize, notifications/initialized, tools/list, tools/call,
 *   ping, notifications/cancelled.
 * - Bounded pending requests with duplicate ID rejection.
 * - Preserves request IDs, handles concurrent requests and out-of-order replies.
 * - Writes ONLY JSON-RPC messages to stdout; sanitized diagnostics to stderr.
 * - Never interpolates user input into shell commands.
 */
const DEFAULT_MAX_MESSAGE_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_MAX_PENDING_REQUESTS = 32;
const DEFAULT_PROTOCOL_VERSION = '2024-11-05';
const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(['2024-11-05', '2025-03-26', '2025-06-18']);

const JSONRPC_ERRORS = Object.freeze({
    PARSE_ERROR: -32700,
    INVALID_REQUEST: -32600,
    METHOD_NOT_FOUND: -32601,
    INVALID_PARAMS: -32602,
    INTERNAL_ERROR: -32603,
    MESSAGE_TOO_LARGE: -32001,
    TOO_MANY_PENDING: -32002
});

function hasUnsafeKeysDeep(value, depth = 0) {
    if (depth > 32) return true;
    if (!value || typeof value !== 'object') return false;
    if (Array.isArray(value)) {
        for (const item of value) {
            if (hasUnsafeKeysDeep(item, depth + 1)) return true;
        }
        return false;
    }
    for (const k of Object.keys(value)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') return true;
        if (hasUnsafeKeysDeep(value[k], depth + 1)) return true;
    }
    return false;
}

function isValidRequestId(id) {
    if (typeof id === 'string') return id.length > 0 && id.length <= 256;
    if (typeof id === 'number') return Number.isSafeInteger(id);
    return false;
}

function idKey(id) {
    return `${typeof id}:${String(id)}`;
}

function formatErrorResponse(id, code, message, data) {
    const err = { code, message: String(message).slice(0, 256) };
    if (data !== undefined) err.data = data;
    return { jsonrpc: '2.0', id: id === undefined ? null : id, error: err };
}

function formatSuccessResponse(id, result) {
    return { jsonrpc: '2.0', id, result };
}

function createLineFramer(onMessage, onOversize, maxBytes) {
    let buffer = Buffer.alloc(0);
    let discardingOversize = false;

    return {
        push(chunk) {
            let offset = 0;
            while (offset < chunk.length) {
                const nlIdx = chunk.indexOf(0x0a, offset); // '\n'
                if (nlIdx === -1) {
                    const remaining = chunk.subarray(offset);
                    if (discardingOversize) {
                        return;
                    }
                    if (buffer.length + remaining.length > maxBytes) {
                        buffer = Buffer.alloc(0);
                        discardingOversize = true;
                        onOversize();
                        return;
                    }
                    buffer = Buffer.concat([buffer, remaining]);
                    return;
                }

                const slice = chunk.subarray(offset, nlIdx);
                offset = nlIdx + 1;

                if (discardingOversize) {
                    discardingOversize = false;
                    continue;
                }

                if (buffer.length + slice.length > maxBytes) {
                    buffer = Buffer.alloc(0);
                    onOversize();
                    continue;
                }

                const lineBuf = buffer.length > 0 ? Buffer.concat([buffer, slice]) : slice;
                buffer = Buffer.alloc(0);

                // Trim optional trailing CR
                let end = lineBuf.length;
                if (end > 0 && lineBuf[end - 1] === 0x0d) end -= 1;
                if (end === 0) continue;

                onMessage(lineBuf.subarray(0, end).toString('utf8'));
            }
        }
    };
}

function createMcpStdioProxy({
    router,
    input = process.stdin,
    output = process.stdout,
    diag = process.stderr,
    maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES,
    maxPendingRequests = DEFAULT_MAX_PENDING_REQUESTS,
    onClose = null
}) {
    if (!router || typeof router.listTools !== 'function' || typeof router.callTool !== 'function') {
        throw Error('INVALID_ROUTER');
    }

    const pending = new Map(); // idKey -> { id, controller }
    let closed = false;
    let initialized = false;
    let negotiatedSession = false;

    function logDiag(event, code = null) {
        if (!diag || closed) return;
        try {
            const payload = {
                component: 'rc22-mcp-proxy',
                event: String(event).slice(0, 64),
                at: new Date().toISOString()
            };
            if (code) payload.code = String(code).slice(0, 64);
            diag.write(JSON.stringify(payload) + '\n');
        } catch {
            // Diagnostics must never crash the proxy.
        }
    }

    function send(message) {
        if (closed) return;
        try {
            const line = JSON.stringify(message);
            if (Buffer.byteLength(line) > maxMessageBytes) {
                output.write(JSON.stringify(formatErrorResponse(message.id, JSONRPC_ERRORS.MESSAGE_TOO_LARGE, 'MESSAGE_TOO_LARGE')) + '\n');
                return;
            }
            output.write(line + '\n');
        } catch (err) {
            logDiag('WRITE_ERROR', err && err.code ? err.code : 'STREAM_ERROR');
        }
    }

    async function dispatchRequest(id, method, params, controller) {
        if (method === 'initialize') {
            if (params !== undefined && (typeof params !== 'object' || params === null || Array.isArray(params))) {
                send(formatErrorResponse(id, JSONRPC_ERRORS.INVALID_PARAMS, 'INVALID_PARAMS'));
                return;
            }
            const reqVersion = params && typeof params.protocolVersion === 'string'
                ? params.protocolVersion
                : DEFAULT_PROTOCOL_VERSION;
            const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(reqVersion)
                ? reqVersion
                : DEFAULT_PROTOCOL_VERSION;
            const caps = typeof router.getCapabilities === 'function' ? router.getCapabilities() : {};
            if (negotiatedSession) return send(formatErrorResponse(id, -32600, 'ALREADY_INITIALIZED'));
            negotiatedSession = true;
            send(formatSuccessResponse(id, {
                protocolVersion: negotiated,
                capabilities: {
                    tools: {}
                },
                serverInfo: {
                    name: 'integra-rc22-mcp-proxy',
                    version: '0.22.0',
                    syntheticOnly: caps.syntheticOnly === true,
                    codingMode: caps.mode || 'DISABLED'
                }
            }));
            return;
        }

        if (method === 'ping') {
            send(formatSuccessResponse(id, {}));
            return;
        }

        if (!initialized) return send(formatErrorResponse(id, -32002, 'NOT_INITIALIZED'));
        if (method === 'tools/list') {
            try {
                const tools = await router.listTools();
                send(formatSuccessResponse(id, { tools }));
            } catch (err) {
                const code = err && err.code ? err.code : 'TOOL_LIST_FAILED';
                logDiag('TOOLS_LIST_ERROR', code);
                send(formatErrorResponse(id, JSONRPC_ERRORS.INTERNAL_ERROR, code));
            }
            return;
        }

        if (method === 'tools/call') {
            if (!params || typeof params !== 'object' || Array.isArray(params)) {
                send(formatErrorResponse(id, JSONRPC_ERRORS.INVALID_PARAMS, 'INVALID_PARAMS'));
                return;
            }
            const toolName = params.name;
            const toolArgs = params.arguments === undefined ? {} : params.arguments;
            if (typeof toolName !== 'string' || !toolName || toolName.length > 128) {
                send(formatErrorResponse(id, JSONRPC_ERRORS.INVALID_PARAMS, 'INVALID_TOOL_NAME'));
                return;
            }
            if (!toolArgs || typeof toolArgs !== 'object' || Array.isArray(toolArgs)) {
                send(formatErrorResponse(id, JSONRPC_ERRORS.INVALID_PARAMS, 'INVALID_TOOL_ARGUMENTS'));
                return;
            }
            try {
                const result = await router.callTool(toolName, toolArgs, controller.signal);
                send(formatSuccessResponse(id, {
                    content: [{ type: 'text', text: JSON.stringify(result) }],
                    structuredContent: result,
                    isError: false
                }));
            } catch (err) {
                const code = err && err.code ? err.code : 'TOOL_CALL_FAILED';
                logDiag('TOOL_CALL_ERROR', code);
                const errPayload = { error: code };
                send(formatSuccessResponse(id, {
                    content: [{ type: 'text', text: JSON.stringify(errPayload) }],
                    structuredContent: errPayload,
                    isError: true
                }));
            }
            return;
        }

        send(formatErrorResponse(id, JSONRPC_ERRORS.METHOD_NOT_FOUND, 'METHOD_NOT_FOUND'));
    }

    function handleNotification(method, params) {
        if (method === 'notifications/initialized' && negotiatedSession) {
            initialized = true;
            logDiag('CLIENT_INITIALIZED');
            return;
        }
        if (method === 'notifications/cancelled') {
            if (params && typeof params === 'object' && isValidRequestId(params.requestId)) {
                const key = idKey(params.requestId);
                const entry = pending.get(key);
                if (entry) {
                    entry.controller.abort();
                    logDiag('REQUEST_CANCELLED');
                }
            }
            return;
        }
        logDiag('UNKNOWN_NOTIFICATION_IGNORED');
    }

    function handleRawMessage(raw) {
        if (closed) return;
        let msg;
        try {
            msg = JSON.parse(raw);
        } catch {
            logDiag('PARSE_ERROR');
            send(formatErrorResponse(null, JSONRPC_ERRORS.PARSE_ERROR, 'PARSE_ERROR'));
            return;
        }

        if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
            send(formatErrorResponse(null, JSONRPC_ERRORS.INVALID_REQUEST, 'INVALID_REQUEST'));
            return;
        }
        if (hasUnsafeKeysDeep(msg)) {
            send(formatErrorResponse(
                isValidRequestId(msg.id) ? msg.id : null,
                JSONRPC_ERRORS.INVALID_REQUEST,
                'UNSAFE_JSON_KEY'
            ));
            return;
        }
        if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' || !msg.method || msg.method.length > 128) {
            send(formatErrorResponse(
                isValidRequestId(msg.id) ? msg.id : null,
                JSONRPC_ERRORS.INVALID_REQUEST,
                'INVALID_REQUEST'
            ));
            return;
        }

        const isNotification = !Object.prototype.hasOwnProperty.call(msg, 'id');
        if (isNotification) {
            handleNotification(msg.method, msg.params);
            return;
        }

        if (!isValidRequestId(msg.id)) {
            send(formatErrorResponse(null, JSONRPC_ERRORS.INVALID_REQUEST, 'INVALID_REQUEST_ID'));
            return;
        }

        const key = idKey(msg.id);
        if (pending.has(key)) {
            logDiag('DUPLICATE_REQUEST_ID');
            send(formatErrorResponse(null, JSONRPC_ERRORS.INVALID_REQUEST, 'DUPLICATE_REQUEST_ID'));
            return;
        }
        if (pending.size >= maxPendingRequests) {
            logDiag('TOO_MANY_PENDING');
            send(formatErrorResponse(msg.id, JSONRPC_ERRORS.TOO_MANY_PENDING, 'TOO_MANY_PENDING_REQUESTS'));
            return;
        }

        const controller = new AbortController();
        pending.set(key, { id: msg.id, controller });

        Promise.resolve()
            .then(() => dispatchRequest(msg.id, msg.method, msg.params, controller))
            .catch(err => {
                const code = err && err.code ? err.code : 'INTERNAL_ERROR';
                logDiag('DISPATCH_ERROR', code);
                send(formatErrorResponse(msg.id, JSONRPC_ERRORS.INTERNAL_ERROR, code));
            })
            .finally(() => {
                pending.delete(key);
            });
    }

    const framer = createLineFramer(
        handleRawMessage,
        () => {
            logDiag('MESSAGE_TOO_LARGE');
            send(formatErrorResponse(null, JSONRPC_ERRORS.MESSAGE_TOO_LARGE, 'MESSAGE_TOO_LARGE'));
        },
        maxMessageBytes
    );

    const onData = chunk => {
        framer.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8'));
    };

    const onEnd = () => {
        close('INPUT_EOF');
    };

    function close(reason = 'CLOSE') {
        if (closed) return;
        closed = true;
        input.removeListener('data', onData);
        input.removeListener('end', onEnd);
        for (const entry of pending.values()) {
            entry.controller.abort();
        }
        pending.clear();
        if (typeof onClose === 'function') {
            try { onClose(reason); } catch { /* ignore */ }
        }
    }

    input.on('data', onData);
    input.on('end', onEnd);

    return {
        close,
        get pendingCount() {
            return pending.size;
        },
        get isInitialized() {
            return initialized;
        },
        get isClosed() {
            return closed;
        }
    };
}

/**
 * Lightweight MCP stdio JSON-RPC 2.0 client used by CI harnesses and tests.
 */
function createStdioMcpClient(writeStream, readStream, options = {}) {
    const maxMessageBytes = options.maxMessageBytes || DEFAULT_MAX_MESSAGE_BYTES;
    let nextId = 1;
    const inflight = new Map();
    let closed = false;

    function handleLine(raw) {
        let msg;
        try {
            msg = JSON.parse(raw);
        } catch {
            return;
        }
        if (!msg || typeof msg !== 'object' || !Object.prototype.hasOwnProperty.call(msg, 'id')) {
            return;
        }
        const key = idKey(msg.id);
        const entry = inflight.get(key);
        if (!entry) return;
        inflight.delete(key);
        if (entry.timer) clearTimeout(entry.timer);
        if (msg.error) {
            const err = new Error(msg.error.message || 'JSONRPC_ERROR');
            err.code = msg.error.message || 'JSONRPC_ERROR';
            err.rpcCode = msg.error.code;
            entry.reject(err);
        } else {
            entry.resolve(msg.result);
        }
    }

    const framer = createLineFramer(handleLine, () => {}, maxMessageBytes);
    const onData = chunk => {
        framer.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8'));
    };
    const onEnd = () => close(new Error('TRANSPORT_CLOSED'));
    readStream.on('data', onData);
    readStream.on('end', onEnd);

    function sendRaw(obj) {
        writeStream.write(JSON.stringify(obj) + '\n');
    }

    function request(method, params, opts = {}) {
        if (closed) return Promise.reject(new Error('TRANSPORT_CLOSED'));
        const id = opts.id !== undefined ? opts.id : nextId++;
        const key = idKey(id);
        if (inflight.has(key)) return Promise.reject(new Error('DUPLICATE_REQUEST_ID'));
        const timeoutMs = opts.timeoutMs || options.timeoutMs || 15000;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                inflight.delete(key);
                const err = new Error('MCP_CALL_TIMEOUT');
                err.code = 'MCP_CALL_TIMEOUT';
                reject(err);
            }, timeoutMs);
            inflight.set(key, { resolve, reject, timer });
            const payload = { jsonrpc: '2.0', id, method };
            if (params !== undefined) payload.params = params;
            sendRaw(payload);
        });
    }

    function notify(method, params) {
        if (closed) return;
        const payload = { jsonrpc: '2.0', method };
        if (params !== undefined) payload.params = params;
        sendRaw(payload);
    }

    async function callTool(name, args = {}, signal = null) {
        if (signal && signal.aborted) {
            const err = new Error('ABORTED');
            err.code = 'ABORTED';
            throw err;
        }
        const id = nextId++;
        const onAbort = () => {
            const entry = inflight.get(idKey(id));
            if (!entry) return;
            inflight.delete(idKey(id));
            clearTimeout(entry.timer);
            entry.reject(Object.assign(new Error('ABORTED'),{code:'ABORTED'}));
            notify('notifications/cancelled', { requestId: id });
        };
        if (signal) signal.addEventListener('abort', onAbort, { once: true });
        try {
            const resp = await request('tools/call', { name, arguments: args }, { id });
            if (resp && resp.isError === true) {
                const code = resp.structuredContent && resp.structuredContent.error
                    ? resp.structuredContent.error
                    : 'TOOL_CALL_FAILED';
                const err = new Error(code);
                err.code = code;
                throw err;
            }
            if (resp && resp.structuredContent !== undefined) {
                return resp.structuredContent;
            }
            if (resp && Array.isArray(resp.content) && resp.content[0] && typeof resp.content[0].text === 'string') {
                return JSON.parse(resp.content[0].text);
            }
            return resp;
        } finally {
            if (signal) signal.removeEventListener('abort', onAbort);
        }
    }

    function close(reason = new Error('CLIENT_CLOSED')) {
        if (closed) return;
        closed = true;
        readStream.removeListener('data', onData);
        readStream.removeListener('end', onEnd);
        for (const entry of inflight.values()) {
            if (entry.timer) clearTimeout(entry.timer);
            entry.reject(reason);
        }
        inflight.clear();
    }

    return {
        request,
        notify,
        sendRaw,
        callTool,
        close
    };
}

module.exports = {
    DEFAULT_MAX_MESSAGE_BYTES,
    DEFAULT_MAX_PENDING_REQUESTS,
    DEFAULT_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    JSONRPC_ERRORS,
    createLineFramer,
    createMcpStdioProxy,
    createStdioMcpClient
};
