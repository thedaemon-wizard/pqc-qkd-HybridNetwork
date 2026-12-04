// The checker of VERIFICATION_CHECKLIST row 4.4j.9: miekg/dns v0.6.153 (codeberg.org/miekg/dns, BSD-3-Clause), the
// maintained version 2 of the Go DNS library, reads the zones the DNSSEC lab writes and checks them; its dependencies
// are pinned by go.sum. CI-only (job dnssec); nothing of it is shipped.
module miekgagrees

go 1.27.0

require codeberg.org/miekg/dns v0.6.153

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
