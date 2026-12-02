# Pretty Notebook shared-state qualification

The selected application is `wispsy/prettynb` revision `1661b61229f4347e4aee3f62bedcf12c80443654` (0.13.0). ASGI-08's [installed application profile](https://github.com/wispsy/serve-asgi/blob/090869b2b43a1339f7a7dc4f48cafa36a6413e1b/docs/prettynb-staging.md) inventories its native HTTP factory, authentication, persistence and rollback. This application has no browser WebSocket/SSE feature at the selected revision. Existing clients publish/read over HTTP, including concurrent checked publication and search/navigation refresh.

## Ownership and optional invalidation

Pretty Notebook already keeps SQLite, immutable blobs and committed catalog revision signatures authoritative. Each process's PublicIndex reads the current signature and rebuilds its search/navigation snapshot when it changes. `site.lock` coordinates writers, so messaging is not required for cross-worker correctness. A gateway must not replace these persistence/version rules or turn an ephemeral event into a saved edit.

The qualification-only `scripts/prettynb_worker.py` composes the installed app with an explicitly injected IPCBridge. An application wrapper announces a small `{key: note UUID, version: committed revision}` hint after a successful mutation of the fixture's `/qualified` publication. Worker credentials/channel policy authenticate provenance; no application tokens or document content enter the hint. A VersionedInvalidator callback consults a bounded application-owned cached revision, verifies the announced revision against SQLite under the application's lock, and clears PublicIndex's signature. This is a demonstration for one fixture publication, not a new production route or general application plugin. The application's own signature check remains active.

Each worker starts its application lifespan before subscribing, reloads committed revision state and then marks the bridge reconciled. Worker death loses only transient gateway state. Explicit restart creates a new bridge epoch and reloads current application state instead of requiring broker replay. Broker outage clears messaging readiness while existing HTTP readers still observe committed edits. Authentication, grants, checked-write conflict handling and durable version comparisons remain application-owned.

## Reproduce the installed profile

Build the selected serve-asgi, serve-runner and serve-gateway wheels. Use ASGI-08's `scripts/prepare_prettynb.py` with the pinned application source, `--serving-wheel` and explicit gateway/runner `--extra-wheel` arguments. The resulting candidate excludes the prior servers; the rollback environment retains the exact original application dependency lock. Then run:

```sh
"/tmp/prettynb-profile/candidate/bin/python" scripts/qualify_prettynb.py --manifest /tmp/prettynb-profile/manifest.json --asgi-source /path/to/qualified/serve-asgi --output reports/prettynb.json
```

The controller owns a private 0700 runtime directory, per-worker 0600 credentials, an authenticated local IPC broker and two real application processes sharing only fixture state. It verifies actual bootstrap/authentication and upload/download behavior, warms a reader's search snapshot, races eight conditional writes across both workers (one success, seven conflicts), and verifies publication/search visibility. It kills the reader, commits while it is absent, then verifies explicit rejoin from the current revision. Finally it stops IPC, proves native read reconciliation still works, and reopens the same stopped state through the prior Gunicorn/Uvicorn stack with no messaging adapter.

`application.yaml` runs the profile on Linux/macOS against pinned application/ASGI/runner source and installed wheels. Its sanitized receipt retains source/wheel identities and check names; credentials, content and private logs are excluded. Existing gateway/session/IPC regression suites remain in normal CI.

## Staging and rollback

RUN-07 composes the independently qualified serving, supervision and messaging pieces into a pinned multi-worker staging topology. Keep the adapter optional until an actual application feature needs event-driven refresh. The prior messaging profile is the application's native committed-signature reconciliation; the prior server profile is its pinned Gunicorn/Uvicorn deployment. Stop replacement workers before selecting that profile or restoring complete version-matched stopped-site state. No application checkout, persisted production state or existing service is modified by this qualification. Deployment and publication remain separate operator actions.
