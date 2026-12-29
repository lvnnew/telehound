# Live Teleport differential checks

Compares telehound `what-can` against Teleport's own resource visibility (`GetNodes` / equivalent of `tsh ls`) for fixture users.

## Quick run (local Docker)

```bash
# requires docker + teleport-distroless:17.x
cd test/e2e
sudo docker compose up -d
# apply fixtures/roles.yaml + fixtures/reader.yaml via tctl inside the container
# sign identities, then:
./verify.sh
```

`verify.sh` expects a running cluster on `127.0.0.1:3025` and identities under `/tmp/{alice,bob,telehound}-id`.

## Result (2026-12-29)

Against Teleport Community `17.5.4` (docker):

| User | Teleport API nodes visible | telehound grants | Match |
|------|----------------------------|------------------|-------|
| bob (`e2e-sre`, `*:*`) | 1 (`telehound-e2e`, labels `env=e2e`) | 1 node, logins root/ubuntu | yes |
| alice (`e2e-developer`, `env∈{staging,dev}`) | 0 | 0 | yes |

**Note:** the audit role must include inventory label selectors (`node_labels: {"*":["*"]}`, …). Rules alone are not enough — Teleport filters list results by the caller's labels. See `deploy/telehound-reader.yaml`.

CI: optional workflow `.github/workflows/e2e-teleport.yml` (`workflow_dispatch`).
