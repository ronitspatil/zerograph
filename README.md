# ZeroGraph

ZeroGraph maps AWS identities and data access into a graph, uses CloudTrail evidence to
score excess privilege, and proposes least-privilege changes for review. It connects IAM,
S3, Glue and Lake Formation grants for agents and people, with relationship topics and a
clustered WebGL explorer for large graphs.

Role-session attribution distinguishes individual assumers when evidence permits it.
Accepted proposals become draft pull requests; canary gates control follow-up changes and
rollback creates a revert PR. Your infrastructure pipeline applies approved changes.

## Run the platform

```sh
python3 deploy/init_env.py
docker compose up --build -d
```

Open <http://localhost:3100>. See [operations](docs/operations.md) for development and deployment and [AWS collection](docs/aws-qualification.md)
for read-only collection setup.

## Evidence and capabilities

[Qualification](docs/qualification.md) explains the measured scope of the 100k-node,
precision/recall, query-latency and upload targets, including reproducible commands and
limitations. See [usage evidence](docs/usage-evidence.md), [proposals](docs/proposals.md),
[rollout](docs/rollout.md) and the [global map](docs/global-map.md) for behavior.

## Lightweight config scanner

The standalone scanner remains available without platform services:

```sh
pip install -e '.[dev]'
zerograph scan examples/ -o graph.html --json graph.json
pytest -q
```

It reads Compose, Kubernetes, MCP and LangChain files; see [scanner](docs/config-scanner.md).
