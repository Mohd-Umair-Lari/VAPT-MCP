# OpenCode setup

Clone the repository and install dependencies:

```bash
cd <cloned-repo>
python -m pip install -e .
```

In the OpenCode project configuration, usually `opencode.json`, add:

```json
{
  "mcp": {
    "vapt": {
      "type": "local",
      "command": [
        "vapt-mcp"
      ],
      "enabled": true
    }
  }
}
```

Restart OpenCode and verify the VAPT tools appear.
