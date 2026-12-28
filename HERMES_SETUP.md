# Hermes setup

After cloning this repository, install the standalone MCP command:

```bash
cd <cloned-repo>
python -m pip install -e .
```

Edit Hermes’ configuration file:

```text
Windows: %LOCALAPPDATA%\hermes\config.yaml
Linux/macOS: ~/.config/hermes/config.yaml
```

Add the server under `mcp_servers:`. Replace `<cloned-repo>` with the absolute path to your clone:

```yaml
vapt:
  command: "vapt-mcp"
  args: []
  timeout: 120
```

Restart Hermes or run `/reload-mcp`, then ask it to list the VAPT tools without executing a scan.
