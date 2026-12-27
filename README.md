# Website encryption check for AI assistants

Ask your assistant "does www.example.com use post-quantum encryption?" and get an answer that was measured, not guessed. It's an [MCP](https://modelcontextprotocol.io) server with one free tool. No account or key.

`vulco_check_website` looks at a public website from outside and says:

- whether it offers post-quantum key exchange (X25519MLKEM768)
- its TLS version, and when its certificate runs out
- whether browsers plan to stop trusting its certificate authority on 15 March 2027

## Set it up

You need Node.js 20 or newer. It has no other dependencies.

```sh
git clone https://github.com/Vulco-io/vulco-mcp.git
```

**Claude Code**

```sh
claude mcp add vulco -- node /path/to/vulco-mcp/server.mjs
```

**Claude Desktop, Cursor and others that use a JSON file**

```json
{ "mcpServers": { "vulco": { "command": "node", "args": ["/path/to/vulco-mcp/server.mjs"] } } }
```

**Codex**, in `~/.codex/config.toml`

```toml
[mcp_servers.vulco]
command = "node"
args = ["/path/to/vulco-mcp/server.mjs"]
```

Then try: "Check www.example.com and shop.example.com. Which of them needs work before 15 March 2027?"

## What it sends

The name of the website you ask about goes to vulco.io, which opens it from outside like any visitor. Nothing else leaves your computer. Internal names can't be checked, so don't ask for them.

An address that gives no clear answer is reported as exactly that. It's never counted as a pass.

## With a Vulco account

Set `VULCO_API_KEY` in the environment and your assistant can also read your organisation's findings, the suggested fix for each, and whether a later check saw the fix. It needs a key with the `read` scope.

It can't change anything unless you also set `VULCO_MCP_ALLOW_WRITE=1` and the key has the `remediate` scope. It can then record that a fix has shipped and ask for a new check.

Keep the key out of files you commit.

Made by [Vulco](https://vulco.io/?ref=mcp). We help organisations move to post-quantum encryption.
