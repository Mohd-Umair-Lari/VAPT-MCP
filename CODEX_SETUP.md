# Codex setup

Clone the repository and install dependencies:

```bash
cd <cloned-repo>
python -m pip install -e .
```

In Codex MCP settings, add a local stdio server. Replace `<cloned-repo>` with the absolute path to the user’s clone:

```text
Name: vapt
Command: vapt-mcp
Arguments: none
Transport: stdio
```

Reload MCP and ask Codex to list the VAPT tools without executing anything.
