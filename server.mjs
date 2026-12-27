#!/usr/bin/env node
import { containsCredential, object, readConfig, ToolError } from './api.mjs';
import { createTools } from './tools.mjs';
const CURRENT_VERSION = '2025-06-18';
const LEGACY_VERSION = '2025-03-26';
const MAX_FRAME_BYTES = 64 * 1024;
const MAX_TOOL_BYTES = 160 * 1024;
const MAX_REPLY_BYTES = 192 * 1024;
const success = (id, result) => ({ jsonrpc: '2.0', id, result });
const failure = (id, code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
function toolResult(data, isError = false) {
    // JSON string boundaries are the data delimiters. Escape markup characters and line separators to keep
    // arbitrary text from resembling an outer delimiter even when the client displays the JSON as plain text.
    const text = JSON.stringify(data).replace(/[<>&\u2028\u2029]/g, char => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'));
    const result = { content: [{ type: 'text', text }], ...(isError ? { isError } : {}) };
    if (Buffer.byteLength(JSON.stringify(result)) > MAX_TOOL_BYTES) {
        return toolResult({ message: 'Tool response exceeds the size limit. Narrow the query or lower the page limit.' }, true);
    }
    return result;
}
async function serve() {
    if (process.argv.length > 2)
        throw new ToolError('This server takes no arguments. For your own account, set VULCO_API_KEY in the environment.');
    const config = readConfig();
    const tools = createTools(config);
    let protocolVersion;
    let initialized = false;
    async function handle(value, batched = false) {
        const request = object(value);
        const rawId = request.id;
        const hasId = Object.hasOwn(request, 'id');
        const id = typeof rawId === 'number' && Number.isSafeInteger(rawId) ? rawId
            : typeof rawId === 'string' && rawId.length <= 128 && !containsCredential(rawId, config.key) ? rawId : null;
        if (request.jsonrpc !== '2.0' || typeof request.method !== 'string' || (hasId && id === null)) {
            return failure(null, -32600, 'Invalid Request');
        }
        if (!hasId) {
            if (request.method === 'notifications/initialized' && protocolVersion)
                initialized = true;
            return;
        }
        if (request.params !== undefined && request.params !== object(request.params)) {
            return failure(id, -32602, 'Invalid params');
        }
        const params = object(request.params);
        if (request.method === 'initialize') {
            if (protocolVersion || batched)
                return failure(id, -32600, 'Invalid initialize request');
            const clientInfo = object(params.clientInfo);
            if (typeof params.protocolVersion !== 'string' || !params.capabilities || params.capabilities !== object(params.capabilities)
                || typeof clientInfo.name !== 'string' || typeof clientInfo.version !== 'string') {
                return failure(id, -32602, 'Invalid initialize params');
            }
            protocolVersion = params.protocolVersion === LEGACY_VERSION ? LEGACY_VERSION : CURRENT_VERSION;
            return success(id, {
                protocolVersion, capabilities: { tools: { listChanged: false } },
                serverInfo: { name: 'vulco', version: '1.0.0' },
            });
        }
        if (request.method === 'ping')
            return success(id, {});
        if (!initialized)
            return failure(id, -32002, 'Server not initialized');
        if (request.method === 'tools/list')
            return success(id, { tools: tools.list });
        if (request.method !== 'tools/call')
            return failure(id, -32601, 'Method not found');
        const tool = tools.list.find(item => item.name === params.name);
        if (!tool)
            return failure(id, -32602, 'Unknown or disabled tool');
        const args = tools.validateArgs(params.arguments, tool);
        if (!args)
            return failure(id, -32602, 'Invalid tool arguments');
        try {
            return success(id, toolResult(await tools.call(tool.name, args)));
        }
        catch (err) {
            return success(id, toolResult({ message: err instanceof ToolError ? err.message : 'Tool execution failed.' }, true));
        }
    }
    async function dispatch(value) {
        if (!Array.isArray(value))
            return handle(value);
        // Only the March revision allows batches. Bound aggregate work and keep mutations ordered.
        if (protocolVersion !== LEGACY_VERSION || !value.length || value.length > 8) {
            return failure(null, -32600, 'Invalid Request');
        }
        const replies = [];
        let bytes = 0;
        for (const request of value) {
            const reply = await handle(request, true);
            if (!reply)
                continue;
            bytes += Buffer.byteLength(JSON.stringify(reply));
            replies.push(bytes <= MAX_REPLY_BYTES - 4096 ? reply : failure(reply.id, -32603, 'Batch response exceeds the size limit'));
        }
        return replies.length ? replies : undefined;
    }
    async function write(response) {
        if (!response)
            return;
        let line = JSON.stringify(response);
        if (Buffer.byteLength(line) > MAX_REPLY_BYTES || containsCredential(line, config.key)) {
            line = JSON.stringify(failure(null, -32603, 'Response could not be sent safely'));
        }
        await new Promise((resolve, reject) => {
            process.stdout.write(line + '\n', error => error ? reject(error) : resolve());
        });
    }
    const buffer = Buffer.alloc(MAX_FRAME_BYTES);
    let size = 0;
    let oversized = false;
    const decoder = new TextDecoder('utf-8', { fatal: true });
    async function frame() {
        try {
            if (oversized) {
                await write(failure(null, -32600, 'Request exceeds the size limit'));
                return;
            }
            let value;
            try {
                const line = decoder.decode(buffer.subarray(0, size));
                if (!line.trim())
                    return;
                value = JSON.parse(line);
            }
            catch {
                await write(failure(null, -32700, 'Parse error'));
                return;
            }
            await write(await dispatch(value));
        }
        finally {
            size = 0;
            oversized = false;
        }
    }
    for await (const chunk of process.stdin) {
        let start = 0;
        while (start < chunk.length) {
            const newline = chunk.indexOf(10, start);
            const end = newline === -1 ? chunk.length : newline;
            if (size + end - start > MAX_FRAME_BYTES)
                oversized = true;
            if (!oversized) {
                chunk.copy(buffer, size, start, end);
                size += end - start;
            }
            if (newline !== -1)
                await frame();
            start = end + 1;
        }
    }
    if (size || oversized)
        await frame();
}
process.stdout.on('error', () => { process.exitCode = 1; });
serve().catch(err => {
    process.stderr.write((err instanceof ToolError ? err.message : 'Vulco MCP server stopped.') + '\n');
    process.exitCode = 1;
});
