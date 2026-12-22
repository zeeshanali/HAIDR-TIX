# Adding threat-intelligence feeds

HAIDR-TIX ships with researched sources in `config/sources.yaml`. You can add your own
feeds, such as an ISAC's TAXII server, a vendor's STIX bundle, a CSV list or a GitHub
release, without editing that file. Each added feed lives in its own file in the
drop-in directory `config/sources.d/`, or the directory set in `HAIDR_TIX_SOURCES_DIR`.

There are two ways to add one:

- **CLI:** `haidr-tix source add …` writes `sources.d/<id>.yaml`. It validates the
  definition before writing, and refuses secrets, credentials in URLs and duplicate ids.
- **File:** copy `config/sources.d/example-taxii-feed.yaml.example` to a `.yaml` name and
  edit it. A file holds one source, or `{version: 1, sources: [...]}`.

New feeds start **disabled** until you have checked them.

> **Never put secrets in source files or on the command line.** Authentication names
> environment variables (`--auth-env MY_FEED_TOKEN`). Set their values in your
> environment, `.env` file or secret manager. The CLI refuses anything that looks like
> a token value and never prints it back.

## 1. Add the feed

**TAXII 2.1 collection** (ISAC, CERT, commercial provider):

```bash
haidr-tix source add --id isac-agentic --adapter taxii21 \
  --url https://taxii.example.org/api1/collections/<collection-id>/ \
  --auth-username-env ISAC_TAXII_USER --auth-password-env ISAC_TAXII_PASSWORD \
  --owner "Example ISAC" --reliability B --tlp amber --scope private:isac
```

Use `--auth-env NAME` for a bearer token instead of a username and password.
`--taxii-per-request` sets the page size, and `--taxii-added-after` sets an initial
checkpoint. After the first run, HAIDR-TIX fetches only objects added since the last
run.

**STIX 2.1 bundle at an HTTPS URL:**

```bash
haidr-tix source add --id vendor-bundle --adapter stix_bundle \
  --url https://intel.example.com/feeds/agentic-attacks.stix.json \
  --auth-type header --auth-header X-Api-Key --auth-env VENDOR_API_KEY \
  --license-spdx CC-BY-4.0 --redistribution attribution_required \
  --attribution "Example Security Ltd, CC BY 4.0" --reliability C
```

**CSV list.** Map your columns to a value and a type:

```bash
haidr-tix source add --id partner-csv --adapter csv_feed \
  --url https://partner.example.com/iocs.csv \
  --option 'parser={mapping: {value: indicator, type: kind, frameworks: framework}}' \
  --reliability C
```

The parser also accepts `delimiter`, `has_header`, `columns` (when the file has no
header), `comment_prefix` and a `type_map` inside `mapping`. Use
`mapping: {value: ip, observable_type: ipv4-addr}` for a single-type list.

**GitHub release asset**, such as a project that publishes a STIX bundle with each
release:

```bash
haidr-tix source add --id project-release --adapter github_release \
  --github-repo example-org/agentic-detections --github-asset detections-stix2.1.json \
  --sha256sums-asset SHA256SUMS.txt --require-integrity \
  --license-spdx MIT --redistribution attribution_required --reliability B
```

`GITHUB_TOKEN` is optional. With `--auth-env GITHUB_TOKEN` it raises the GitHub API rate
limit.

Run `haidr-tix source add --help` for every flag. Add `--dry-run` to see the YAML without
writing it, and `--force` to replace a feed you added earlier. `source add` never edits
`config/sources.yaml`, and refuses ids that are already defined anywhere.

## 2. Licence and reliability

- **Licence.** Until `license.reviewed` is true, HAIDR-TIX ingests and scores a feed's
  indicators but never publishes them to public collections. Read the provider's terms,
  then pass `--license-reviewed-by "<person or team>"` (this records today's date), or
  set `reviewed`, `reviewed_by` and `reviewed_at` in the file. Data you may not
  redistribute belongs in a private scope (`--scope private:<name>`) with TLP AMBER or
  higher.
- **Reliability** uses the Admiralty scale, from A (completely reliable) to F (cannot be
  judged). It feeds confidence scoring, and `--reliability-rationale` records why you
  chose it. See [SOURCE_GOVERNANCE.md](../SOURCE_GOVERNANCE.md).

## 3. Check, preview, enable

```bash
haidr-tix source validate                                       # all files parse; lists drop-in files
haidr-tix source check --id isac-agentic                        # read-only reachability and auth probe
haidr-tix ingest --source isac-agentic --include-disabled --dry-run   # fetch, verify, parse; write nothing
```

When the preview looks right, set `enabled: true` in the file, or rerun `source add`
with `--enabled --force`. `haidr-tix source list` shows every source and the file it
comes from.

## 4. What happens next

The worker (`haidr-tix scheduler run`, the `worker` service in Docker Compose, or the
scheduled jobs in the cloud templates) fetches every enabled source automatically on its
schedule. Each run fetches incrementally, verifies integrity, validates and scores the
indicators, then records them in the registry. Indicators that the publication policy
approves are published automatically to your TAXII 2.1 collections. Consumers such as
Microsoft Sentinel then receive them on their next poll. Anything the safety checks flag
waits for analyst review. [SOURCE_GOVERNANCE.md](../SOURCE_GOVERNANCE.md) and
[INSTALL.md](../../INSTALL.md) describe the policy and its settings.

To stop fetching a feed you added, disable it or run `haidr-tix source remove <id>`.
`remove` deletes only drop-in files. Indicators already ingested stay in the registry
until they expire or are reviewed.

## Running in containers and Kubernetes

- **Docker Compose:** mount your `sources.d/` directory into the containers at the same
  path as the main sources file's directory, or point `HAIDR_TIX_SOURCES_DIR` at it.
- **Kubernetes:** a ConfigMap mounted as a directory works as-is. HAIDR-TIX accepts the
  symlinks Kubernetes creates, but only when they point inside the mounted directory.
