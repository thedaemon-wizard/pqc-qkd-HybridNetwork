// The Go client of VERIFICATION_CHECKLIST row 4.4g.48 (CI-only): a default crypto/tls client of Go 1.27.5 that makes one
// HTTPS request to each Traefik server the CI job traefik starts, so that Traefik's access log records the group Go's
// server side took for /tls's group-choice model (services/webui-frontend/src/lib/tls/groupChoice.ts) to be compared
// with. The standard library only; the go line is what makes Go 1.27's GODEBUG defaults apply, as in tools/go-hello.
module pqcqkd/tools/traefik/goclient

go 1.27
