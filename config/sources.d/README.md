# `sources.d/`: drop-in feed definitions

Add your own threat-intelligence feeds here without editing `config/sources.yaml`.

HAIDR-TIX loads the main sources file first, then every `*.yaml` / `*.yml` file in this
directory in filename order. All definitions are validated together. Source ids must be
unique across every file, and an error names both files when they are not.

- One file per feed is easiest. A file can also hold several feeds as
  `{version: 1, sources: [...]}`.
- Other files are ignored: this README, `*.example` templates and hidden files.
- A different directory can be set with `HAIDR_TIX_SOURCES_DIR`.
- Symlinks are accepted only when they point to a file inside this directory, as
  Kubernetes ConfigMap mounts do.
- **Never put secrets in these files.** Authentication refers to environment variable
  *names* (`token_env`, `username_env`, `password_env`). Set the values in your
  environment or secret manager.

The quickest way to add a feed is the CLI, which writes `sources.d/<id>.yaml` for you
and validates it before writing:

```bash
haidr-tix source add --id my-isac-taxii --adapter taxii21 \
  --url https://taxii.example.org/api1/collections/<collection-id>/ \
  --auth-env MY_ISAC_TAXII_TOKEN --reliability B
haidr-tix source check --id my-isac-taxii
haidr-tix ingest --source my-isac-taxii --include-disabled --dry-run
```

`example-taxii-feed.yaml.example` shows a TAXII 2.1 feed and a STIX bundle URL feed. Copy
it to a `.yaml` name and edit it. The full guide is
[docs/sources/ADDING_FEEDS.md](../../docs/sources/ADDING_FEEDS.md).

Operators can commit their own drop-in files in their fork. They are configuration, not
intelligence.
