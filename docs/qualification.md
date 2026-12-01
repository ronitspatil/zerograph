# Capability and qualification scope

ZeroGraph combines the AWS identity optimization platform with an optional standalone
config scanner. The platform was restored from `archive/platform-v1`
(`602f30a29f3e46809dc7ade1f1a705107a94d03d`); historical measurements below describe their
original fixtures, not a new production deployment or a guarantee on arbitrary graphs.

| Capability | Implementation and qualification |
| --- | --- |
| AWS identity access graph | IAM roles/users, S3, Glue tables and Lake Formation grants, including LF tags. [Collector qualification](aws-qualification.md) covers emulated services and corpus tests; full live S3/Glue/LF coverage was blocked by AWS organization permissions. |
| Per-identity excess privilege | CloudTrail STS sessions and role chains attribute observed use to individual assumers when evidence is available. Missing or ambiguous attribution falls back to role-level credit; it never proves every session's human origin. [Usage](usage-evidence.md), [EPI](privilege.md). |
| Least-privilege proposals | Historical synthetic 100k-node evaluation on 2026-10-07 measured **93.26% precision** and **97.26% recall** for high-tier grant removals against planted **non-hub** excess grants. Recall including hub grants was **66.02%**. This is not accuracy across all proposal types or real production permissions. [Proposal qualification](proposals.md). |
| Draft PRs and canary rollback | Accepted eligible inline-policy changes produce draft PRs. One principal per topic is the canary; watch-window gates control follow-up PRs. Rollback generates a revert PR for review and external IaC application. Managed, conditional, wildcard, trust and LF changes retain manual safeguards. [Rollout](rollout.md). |
| 100k nodes and WebGL | The platform publishes 100k-node revisions and renders cluster summaries with bounded progressive expansion. WebGL qualification covers up to 5k visible members, not 100k individual nodes drawn together. [Publication](graph-scale.md), [renderer](global-map.md). |
| Sub-50ms analysis queries | Applies to precomputed overview and first findings page under the documented local fixture, not every graph query, network/proxy latency or arbitrary concurrency. Bounded blast-radius simulation has a different latency budget. [Analysis](revision-analysis.md). |
| 0.5 GB uploads | Target means **500,000,000 total NDJSON bytes per upload session**, split into requests below the 4,000,000-byte body cap. Historical 100k publications uploaded about 112 MB; those results alone do not establish 0.5 GB. Server upload/publication qualification also does not establish browser memory behavior. |

## Reproduce

Install the pinned platform dependencies with Python 3.12 and Node.js 22 (the CI version).
On Node.js 26, run tests with `NODE_OPTIONS=--no-experimental-webstorage` so jsdom owns browser storage. Tests exercise attribution,
AWS collection, proposals, rollout and upload bounds without AWS mutations:

```sh
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.lock -e backend -e .
.venv/bin/pytest -q tests
(cd backend && ../.venv/bin/pytest)
(cd frontend && npm ci && npm run typecheck && npm test && npm run build)
.venv/bin/python -m unittest discover -s deploy/tests -v
```

The scanner distribution is `zerograph`; the platform distribution is
`zerograph-platform`, so installing both does not replace either package.

From `backend/`, use `PYTHONPATH=. ../.venv/bin/python scripts/qualify_scale.py
--sizes 1000 5000 20000 100000 --output scale.json` for precomputed overview/findings
latency with the in-memory graph adapter. `qualify_analysis.py` separately measures
compute-on-read bounded analysis and is not the sub-50ms qualification. For full 100k runtime
qualification use the following scripts with disposable PostgreSQL and empty Memgraph
instances (see each script's `--help`):

- `qualify_proposals.py`: precision/recall, including excluded hub denominator.
- `qualify_usage.py`: session attribution, EPI and coverage guards.
- `qualify_rollout.py`: canary/revert flow with fake Git; live Git is a separate test.
- `qualify_clusters.py`: topology clustering and bounded cluster queries.
- `qualify_publication.py`: chunked HTTP upload, worker publication, concurrent reads,
  retention and backup/restore (requires a second empty graph).

Keep generated reports with the tested commit, seed, machine, environment, byte counts
and measured denominators. Report actual results even when they differ from historical
numbers; a configured limit or passing unit test is not a capacity measurement.


For an actual 0.5 GB aggregate upload and persisted-content verification:

```sh
cd backend
PYTHONPATH=. ../.venv/bin/python scripts/qualify_publication.py \
  --database-url "$DISPOSABLE_POSTGRES_URL" \
  --graph-uri "$EMPTY_MEMGRAPH_URI" \
  --restore-graph-uri "$SECOND_EMPTY_MEMGRAPH_URI" \
  --size 100000 --revisions 2 --minimum-upload-bytes 500000000 \
  --output publication-500mb.json
```

The fixture adds deterministic valid metadata to each node and streams bounded chunks;
the harness verifies persisted payloads after publication. Generator-only validation
emitted 502,988,890 bytes in 130 chunks (largest 3,898,250 bytes). That validates the
fixture, **not** successful HTTP upload or graph publication. Fresh end-to-end 0.5 GB
qualification is pending because the local Docker/Memgraph daemon was unavailable;
the configured body cap remains unchanged.
