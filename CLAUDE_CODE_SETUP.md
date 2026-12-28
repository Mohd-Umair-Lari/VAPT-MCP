# Claude Code setup

Clone the repository and install dependencies:

```bash
cd <cloned-repo>
python -m pip install -e .
```

Create or edit `.mcp.json` in the cloned project:

```json
{
  "mcpServers": {
    "vapt": {
      "command": "vapt-mcp",
      "args": []
    }
  }
}
```

Restart Claude Code and verify that the VAPT tools are available.
