# HAIDR-TIX quick start (about 10 minutes)

Sections 1 to 3 use **synthetic fixtures only**: RFC 5737/3849 documentation addresses
and RFC 2606 names such as `example.com`. Section 4 runs the real feed in Docker Compose;
it fetches the enabled public sources but publishes only to the TAXII server inside the
stack. Until section 5, nothing is published outside your machine. Installation details are in
[INSTALL.md](INSTALL.md); more on the project at <https://tix.haidr.net>.

## 1. Install (2 minutes)

```bash
git clone https://github.com/zeeshanali/HAIDR-TIX.git && cd HAIDR-TIX
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## 2. Run the demo (3 minutes)

```bash
scripts/demo.sh
```

The script uses a throwaway data directory (`var/demo`) and runs the whole pipeline:

1. creates the database schema (SQLite);
2. lists the sources and runs a dry-run ingestion;
3. ingests the synthetic fixture source (scope `private:fixtures`, so it can never reach a
   public collection);
4. shows registry status and the analyst review queue;
5. exports the **staging** collection as STIX 2.1, CSV and JSON with `SHA256SUMS` and a
   signed manifest, then validates the STIX bundle.

Add `--with-taxii` to also start the local OpenTAXII staging server
(`scripts/staging_taxii.sh`, bound to 127.0.0.1) and publish the staging collection to
it. Use `docker compose --profile demo run --rm demo` to run the
same demo in a container.

## 3. Explore (3 minutes)

```bash
export HAIDR_TIX_DATA_DIR=var/demo HAIDR_TIX_TEST_MODE_ALLOW_RESERVED=true \
       HAIDR_TIX_SOURCES_FILE=tests/fixtures/sources.test.yaml
haidr-tix status
haidr-tix review list
ls var/demo/exports/
haidr-tix serve --host 127.0.0.1 --port 8000     # then open http://127.0.0.1:8000/admin
```

Create an API key for the dashboard with `haidr-tix api-keys create --name me --role admin`
(the key is printed once; only its hash is stored).

## 4. Run the live feed with Docker Compose (optional, 5 minutes)

Needs Docker Engine 24+ with Compose v2.24+.

```bash
scripts/init-env.sh              # .env with a unique random secret for every CHANGE-ME
docker compose up -d --build
docker compose ps                # wait until the api is healthy
docker compose exec api haidr-tix status
```

`scripts/init-env.sh` writes `.env` with mode 0600 and never prints the secrets. The
`worker` service then fetches the enabled public sources, scores them, applies the
auto-approval policy and publishes the four public `haidr-*` collections to the bundled
OpenTAXII server. The first pass takes a few minutes; after that it ingests every 4 hours
and publishes every hour. In our test run a fresh install published 938 objects to
`haidr-agentic-indicators`, 221 to `haidr-curated-high-confidence`, 316 to
`haidr-emerging-hunting` and 121 to `haidr-behavioral`. Your numbers will differ as the
sources change.

Anything the policy does not approve waits for an analyst:
`docker compose exec api haidr-tix review list`. How the policy decides is described in
[docs/SOURCE_GOVERNANCE.md](docs/SOURCE_GOVERNANCE.md#automatic-approval).

## 5. Connect Microsoft Sentinel to a staging feed (optional)

Sentinel polls TAXII servers from Microsoft's cloud, so the server must be reachable over
the internet with a **publicly trusted TLS certificate**. A laptop on `localhost` will
not work. For a staging test:

1. Deploy the Compose stack on a small test server with a DNS name
   (see [deployments/linux/README.md](deployments/linux/README.md)), using only
   synthetic or approved data. Create its `.env` with
   `scripts/init-env.sh --site <dns-name>`.
2. Note the TAXII **API root URL** (from `https://<host>/taxii2/`), the **collection ID**
   and the **reader** credentials from `.env`.
3. In Sentinel: **Content hub → Threat Intelligence** solution, then
   **Data connectors → Threat Intelligence - TAXII**. Enter the friendly name, API root
   URL, collection ID, username and password, and choose a polling frequency.
4. After a few minutes, query the indicators:

   ```kusto
   ThreatIntelIndicators
   | where TimeGenerated > ago(1d)
   | summarize arg_max(TimeGenerated, *) by Id
   | where IsActive == true and Revoked == false and ValidUntil > now()
   | project Id, ObservableKey, ObservableValue, Confidence, ValidUntil
   ```

5. Deploy the analytics rules from `detections/` through Sentinel Repositories to a
   **staging** workspace first. The full guide is
   [docs/integrations/SENTINEL.md](docs/integrations/SENTINEL.md).

Remove the test data connector and the reader account when you finish.

## Next steps

- Review `config/sources.yaml`. The enabled public sources ship with their licence
  reviews recorded; check that the terms fit your own use.
- Add your own feeds (an ISAC's TAXII server, a vendor's STIX bundle, a CSV list) with
  `haidr-tix source add` or a file in `config/sources.d/`:
  [docs/sources/ADDING_FEEDS.md](docs/sources/ADDING_FEEDS.md).
- Read [docs/SOURCE_GOVERNANCE.md](docs/SOURCE_GOVERNANCE.md) before publishing anything.
- Choose a production topology in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
