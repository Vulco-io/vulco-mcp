const MAX_RESPONSE_BYTES = 1024 * 1024;
export class ToolError extends Error {
}
/** Without a key only the free website check is offered. With one, the tools for that Vulco account are added. */
export function readConfig() {
    const key = process.env.VULCO_API_KEY?.trim() || null;
    const rawUrl = process.env.VULCO_URL?.trim() || 'https://vulco.io';
    if (key && !/^vqs_live_[A-Za-z0-9_-]{43}$/.test(key))
        throw new ToolError('VULCO_API_KEY has an invalid format.');
    let url;
    try {
        url = new URL(rawUrl);
    }
    catch {
        throw new ToolError('VULCO_URL must be an HTTPS origin.');
    }
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.username || url.password || url.search || url.hash || url.pathname !== '/' || (key && rawUrl.includes(key))
        || (url.protocol !== 'https:' && !(url.protocol === 'http:' && local))) {
        throw new ToolError('VULCO_URL must be an HTTPS origin. HTTP is permitted on loopback only.');
    }
    return { url, key, allowWrite: process.env.VULCO_MCP_ALLOW_WRITE === '1' };
}
export function object(value) {
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}
export function array(value) {
    return Array.isArray(value) ? value : [];
}
export function containsCredential(value, key) {
    return (key !== null && value.includes(key)) || /vqs_live_[A-Za-z0-9_-]{43}/.test(value);
}
export function redact(value, key) {
    return (key === null ? value : value.replaceAll(key, '[redacted]')).replace(/vqs_live_[A-Za-z0-9_-]{43}/g, '[redacted]');
}
async function readJson(response) {
    if (!response.body || Number(response.headers.get('content-length')) > MAX_RESPONSE_BYTES) {
        void response.body?.cancel().catch(() => { });
        throw new ToolError('Vulco API response is missing or exceeds the size limit.');
    }
    const reader = response.body.getReader();
    const chunks = [];
    let bytes = 0;
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done)
                break;
            bytes += value.byteLength;
            if (bytes > MAX_RESPONSE_BYTES) {
                void reader.cancel().catch(() => { });
                throw new ToolError('Vulco API response exceeds the size limit.');
            }
            chunks.push(value);
        }
    }
    finally {
        reader.releaseLock();
    }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, bytes)));
}
/** The free check. Nothing but the website's name is sent, and no key even when there is one. */
export async function checkWebsite(config, website, require) {
    const signal = AbortSignal.timeout(60_000), query = new URLSearchParams({ format: 'json', ...(require ? { require } : {}) });
    try {
        const response = await fetch(new URL(`/pq/${encodeURIComponent(website)}?${query}`, config.url), {
            redirect: 'manual', signal, headers: { Accept: 'application/json', 'User-Agent': 'vulco-mcp', 'x-vulco-from': 'mcp /' },
        });
        // 417 means a requirement isn't met, 424 that there was no clear answer. Both carry the details.
        if (![200, 417, 424].includes(response.status) || !/json/.test(response.headers.get('content-type') ?? '')) {
            void response.body?.cancel().catch(() => { });
            throw new ToolError(response.status === 400 ? 'That is not a public website address.' : response.status === 429 ? 'Too many checks from here just now. Try again in a few minutes.' : 'The website check did not answer.');
        }
        return object(await readJson(response));
    }
    catch (err) {
        if (err instanceof ToolError) throw err;
        throw new ToolError(signal.aborted ? 'The website check took too long.' : 'Could not reach the website check.');
    }
}
export function apiClient(config) {
    return async (path, method = 'GET', body) => {
        const signal = AbortSignal.timeout(10_000);
        try {
            const response = await fetch(new URL(path, config.url), {
                method, redirect: 'manual', signal,
                headers: {
                    Authorization: `Bearer ${config.key}`,
                    Accept: 'application/json',
                    ...(body ? { 'Content-Type': 'application/json' } : {}),
                },
                body: body ? JSON.stringify(body) : undefined,
            });
            if (!response.ok) {
                void response.body?.cancel().catch(() => { });
                if (response.status >= 300 && response.status < 400)
                    throw new ToolError('Vulco API redirects are disabled.');
                const messages = {
                    401: 'Vulco API authentication failed (401).',
                    403: 'The API key lacks the required scope (403).',
                    404: 'Finding was not found in the key’s organization (404).',
                    409: 'The finding cannot be updated or has no active source that can be rescanned (409).',
                    429: 'Vulco API rate limit reached (429). Retry later.',
                };
                throw new ToolError(messages[response.status] ?? 'Vulco API request failed.');
            }
            const parsed = await readJson(response);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
                throw new ToolError('Invalid Vulco API response.');
            return parsed;
        }
        catch (err) {
            if (err instanceof ToolError)
                throw err;
            throw new ToolError(signal.aborted ? 'Vulco API request timed out.' : 'Could not read the Vulco API response.');
        }
    };
}
