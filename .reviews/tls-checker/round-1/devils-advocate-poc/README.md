# devils-advocate round 1 PoCs (outside the build; no application code touched)

- `host-cap-lockout.test.ts` (DA-tls-checker-6): from apps/web run
  `npx vitest run --config ../../.reviews/tls-checker/round-1/devils-advocate-poc/vitest.config.mts`.
  A FAILING test means the attack worked.
- `go_handshake_poc_test.go.txt`, `go_aia_*_poc_test.go.txt`: standalone module (`go.mod.txt`).
  Copy into an empty dir as `*_test.go` + `go.mod`, run `go test -v -count=1 ./...` with go1.27.5.
  The AIA test only shows the fetch on darwin (platform verifier); on Linux it shows 0 fetches.
- `go-poc-output.txt`: captured output (macOS arm64, go1.27.5).
