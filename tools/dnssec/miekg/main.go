// The checker of VERIFICATION_CHECKLIST row 4.4j.9: miekg/dns v0.6.153 (codeberg.org/miekg/dns, BSD-3-Clause), the
// maintained version 2 of the Go DNS library (github.com/miekg/dns, version 1, says it "will only see specific fixes"
// and will be archived), reads the zones the DNSSEC lab writes (services/webui-frontend/src/lib/dnssec/
// dnssecExport.test.ts) and checks each as a zone checker does, with the library's own zone parser, key tags, DS
// digests, RRSIG verification (algorithms 8, 13, 15 and 18, ML-DSA-44 through Go 1.27's crypto/mldsa) and NSEC3 hash:
//
//  1. a DNSKEY with the DS's key tag and algorithm and the Zone Key flag whose DS (DNSKEY.ToDS) is the DS;
//  2. that key's RRSIG over the DNSKEY RRset, valid at the validator's time (RRSIG.ValidPeriod) and verifying
//     (RRSIG.Verify); the chain stops here if not;
//  3. every other RRset, in canonical order, with an RRSIG by a DNSKEY of the zone, valid then and verifying;
//  4. with NSEC: an NSEC at each name in canonical order (RFC 4034 section 6.1), its next name the following name and
//     the last's the apex, listing the types at its name with RRSIG and NSEC;
//     with NSEC3: the NSEC3PARAM at the apex, SHA-1 with 0 iterations (RFC 9276 section 3.1: a zone MUST use 0); an
//     NSEC3 of its parameters at the hash (dnsutil.NSEC3Name) of every name, an owner's or an empty non-terminal's, and
//     none elsewhere (RFC 5155 sections 4 and 7.1); each next hashed owner name the following hash, the last's the
//     first's; each listing the types at its name, with RRSIG where it has any.
//
// The first thing found wrong is the zone's verdict, which must be /dnssec's (cases.tsv: refused at some step, or
// secure) and, for a zone a break changed, the reason pinned below for that break. It reads files only: it calls
// nothing of the library that opens a socket, and CI runs it in a container with no network.
//
//	miekg-agrees <DNSSEC_EXPORT_DIR>/dnssec
//
// Exits 1 on any disagreement, or when there is nothing to check. CI only (job dnssec); nothing of it is shipped.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

const origin = "lab.example."

// The first finding for each break, or its start; a good zone (with NSEC3 too, salted or with the Opt-Out flag) has
// none. The hashes are those of the lab's names with RFC 9276's parameters, and, for the break of the NSEC3PARAM, with
// the salt 5A it names.
var reasons = map[string]string{
	"rrsig-byte":       "www.lab.example. A: the signature does not verify",
	"expired":          "www.lab.example. A: it expired at",
	"not-yet-valid":    "www.lab.example. A: its inception,",
	"key-tag":          "www.lab.example. A: no DNSKEY of the zone has its key tag",
	"ds-digest":        "a DNSKEY has the DS's key tag and algorithm, but not its digest",
	"ds-algorithm":     "no DNSKEY has the DS's key tag and algorithm",
	"nsec-missing":     "lab.example. has no NSEC",
	"nsec3-hash":       "www.lab.example. has no NSEC3, at MP2N9NEQCHDA8FJ7ERR34CK76UFSAK6R",
	"nsec3-gap":        "the NSEC3 chain breaks at MP2N9NEQCHDA8FJ7ERR34CK76UFSAK6R: its next hashed owner name is U2VLLQKS6L304QFJA6VUPHCM65VP4QB2, the next NSEC3's 04VB0R8R70OH5TL9A2UHNPG063F7BEP5",
	"nsec3-iterations": "the NSEC3PARAM has 501 iterations, and RFC 9276 section 3.1 says a zone MUST use 0",
	"nsec3param":       "lab.example. has no NSEC3, at IGTIOS7IL8876I6E1USJCQ9OOIVN9QPS",
}

// rrset is the records of one owner and type, with the RRSIGs that cover them.
type rrset struct {
	name string
	typ  uint16
	rrs  []dns.RR
	sigs []*dns.RRSIG
}

type zone struct {
	sets  []*rrset
	byKey map[string]*rrset
}

func key(name string, typ uint16) string {
	return dnsutil.Canonical(name) + "/" + strconv.Itoa(int(typ))
}

func (z *zone) set(name string, typ uint16) *rrset {
	k := key(name, typ)
	s := z.byKey[k]
	if s == nil {
		s = &rrset{name: dnsutil.Canonical(name), typ: typ}
		z.byKey[k] = s
		z.sets = append(z.sets, s)
	}
	return s
}

func readZone(path string) (*zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zp := dns.NewZoneParser(f, origin, path)
	zp.SkipDirectives = true
	z := &zone{byKey: map[string]*rrset{}}
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if sig, isSig := rr.(*dns.RRSIG); isSig {
			s := z.set(rr.Header().Name, sig.TypeCovered)
			s.sigs = append(s.sigs, sig)
			continue
		}
		s := z.set(rr.Header().Name, dns.RRToType(rr))
		s.rrs = append(s.rrs, rr)
	}
	if err := zp.Err(); err != nil {
		return nil, err
	}
	// Canonical order: by name (RFC 4034 section 6.1), then by type.
	slices.SortFunc(z.sets, func(a, b *rrset) int {
		if c := dns.CompareName(a.name, b.name); c != 0 {
			return c
		}
		return int(a.typ) - int(b.typ)
	})
	return z, nil
}

func typeName(t uint16) string {
	if s, ok := dns.TypeToString[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func when(t uint32) string { return time.Unix(int64(t), 0).UTC().Format("2006-01-02T15:04:05Z") }

// holds says why no RRSIG of `s` holds under `keys` at `now`, or "" if one does: its validity period, a key of the
// zone with its key tag and algorithm, and its signature, in that order.
func holds(s *rrset, keys []*dns.DNSKEY, now time.Time) string {
	if len(s.rrs) == 0 {
		return "no such RRset"
	}
	if len(s.sigs) == 0 {
		return "no RRSIG covers it"
	}
	var why []string
	for _, sig := range s.sigs {
		reason := func() string {
			if !sig.ValidPeriod(now) {
				// Serial number arithmetic, as ValidPeriod's: an inception after now, or an expiration before it.
				if int32(sig.Inception-uint32(now.Unix())) > 0 {
					return fmt.Sprintf("its inception, %s, is after the validator's time", when(sig.Inception))
				}
				return fmt.Sprintf("it expired at %s, before the validator's time", when(sig.Expiration))
			}
			var k *dns.DNSKEY
			for _, c := range keys {
				if c.KeyTag() == sig.KeyTag && c.Algorithm == sig.Algorithm && c.Flags&dns.FlagZONE != 0 {
					k = c
				}
			}
			if k == nil {
				return fmt.Sprintf("no DNSKEY of the zone has its key tag %d and algorithm %d", sig.KeyTag, sig.Algorithm)
			}
			if err := sig.Verify(k, s.rrs, &dns.SignOption{}); err != nil {
				return fmt.Sprintf("the signature does not verify (%v)", err)
			}
			return ""
		}()
		if reason == "" {
			return ""
		}
		why = append(why, reason)
	}
	return why[0]
}

// firstLabel is a name's leftmost label: the names here have no escaped dot.
func firstLabel(name string) string { return name[:strings.IndexByte(name, '.')] }

func parent(name string) string {
	if i := strings.IndexByte(name, '.'); i >= 0 && i+1 < len(name) {
		return name[i+1:]
	}
	return "."
}

// names are the zone's names: each owner but an NSEC3's, and each empty non-terminal between one and the apex.
func (z *zone) names() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range z.sets {
		if s.typ == dns.TypeNSEC3 {
			continue
		}
		for n := s.name; ; n = parent(n) {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
			if dns.EqualName(n, origin) || n == "." {
				break
			}
		}
	}
	slices.SortFunc(out, dns.CompareName)
	return out
}

// typesAt are the types of the RRsets at `name`, RRSIG and the denial's own records aside.
func (z *zone) typesAt(name string) []uint16 {
	var out []uint16
	for _, s := range z.sets {
		if dns.EqualName(s.name, name) && s.typ != dns.TypeNSEC && s.typ != dns.TypeNSEC3 && len(s.rrs) > 0 {
			out = append(out, s.typ)
		}
	}
	return out
}

func sortedTypes(ts []uint16) []uint16 {
	out := slices.Clone(ts)
	slices.Sort(out)
	return slices.Compact(out)
}

func typesText(ts []uint16) string {
	var out []string
	for _, t := range ts {
		out = append(out, typeName(t))
	}
	return strings.Join(out, " ")
}

// check is every finding about the zone, in the order this program checks: the first is its verdict.
func check(z *zone, ds *dns.DS, now time.Time) []string {
	dnskeys := z.byKey[key(origin, dns.TypeDNSKEY)]
	if dnskeys == nil {
		return []string{"the zone has no DNSKEY RRset"}
	}
	var keys []*dns.DNSKEY
	for _, rr := range dnskeys.rrs {
		keys = append(keys, rr.(*dns.DNSKEY))
	}
	// 1. The DS: a DNSKEY with its key tag and algorithm and the Zone Key flag, whose DS is the DS.
	var named, matched []*dns.DNSKEY
	for _, k := range keys {
		if k.KeyTag() == ds.KeyTag && k.Algorithm == ds.Algorithm && k.Flags&dns.FlagZONE != 0 {
			named = append(named, k)
			if d := k.ToDS(ds.DigestType); d != nil && strings.EqualFold(d.Digest, ds.Digest) {
				matched = append(matched, k)
			}
		}
	}
	if len(matched) == 0 {
		if len(named) > 0 {
			return []string{"a DNSKEY has the DS's key tag and algorithm, but not its digest"}
		}
		return []string{"no DNSKEY has the DS's key tag and algorithm"}
	}
	// 2. The DNSKEY RRset, by the key the DS names.
	if why := holds(dnskeys, matched, now); why != "" {
		return []string{"the DNSKEY RRset's RRSIG by the DS's key: " + why}
	}
	// 3. Every other RRset, by any key of the zone.
	var found []string
	for _, s := range z.sets {
		if s.typ == dns.TypeDNSKEY {
			continue
		}
		if why := holds(s, keys, now); why != "" {
			found = append(found, fmt.Sprintf("%s %s: %s", s.name, typeName(s.typ), why))
		}
	}
	// 4. The denial of existence: NSEC3 where the apex has an NSEC3PARAM.
	if z.byKey[key(origin, dns.TypeNSEC3PARAM)] != nil {
		return append(found, z.nsec3Chain()...)
	}
	return append(found, z.nsecChain()...)
}

func (z *zone) nsecChain() []string {
	var found []string
	names := z.names()
	for i, n := range names {
		s := z.byKey[key(n, dns.TypeNSEC)]
		if s == nil || len(s.rrs) != 1 {
			found = append(found, fmt.Sprintf("%s has no NSEC", n))
			continue
		}
		nsec := s.rrs[0].(*dns.NSEC)
		if want := names[(i+1)%len(names)]; !dns.EqualName(nsec.NextDomain, want) {
			found = append(found, fmt.Sprintf("the NSEC at %s names %s next, not %s", n, nsec.NextDomain, want))
		}
		want := sortedTypes(append(z.typesAt(n), dns.TypeRRSIG, dns.TypeNSEC))
		if got := sortedTypes(nsec.TypeBitMap); !slices.Equal(got, want) {
			found = append(found, fmt.Sprintf("the NSEC at %s lists %s, not %s", n, typesText(got), typesText(want)))
		}
	}
	return found
}

func (z *zone) nsec3Chain() []string {
	var param *dns.NSEC3PARAM
	for _, rr := range z.byKey[key(origin, dns.TypeNSEC3PARAM)].rrs {
		if p := rr.(*dns.NSEC3PARAM); p.Flags == 0 {
			param = p
		}
	}
	if param == nil || param.Hash != dns.SHA1 {
		return []string{"no NSEC3PARAM with flags 0 and hash algorithm 1, SHA-1"}
	}
	var found []string
	if param.Iterations > 0 {
		found = append(found, fmt.Sprintf("the NSEC3PARAM has %d iterations, and RFC 9276 section 3.1 says a zone MUST use 0",
			param.Iterations))
	}
	same := func(n *dns.NSEC3) bool {
		return n.Hash == param.Hash && n.Iterations == param.Iterations && strings.EqualFold(n.Salt, param.Salt)
	}
	// The NSEC3 records by the hash their owner names carry.
	byHash := map[string]*dns.NSEC3{}
	var owners []string
	for _, s := range z.sets {
		if s.typ != dns.TypeNSEC3 {
			continue
		}
		h := strings.ToUpper(firstLabel(s.name))
		owners = append(owners, h)
		byHash[h] = s.rrs[0].(*dns.NSEC3)
	}
	// One of the NSEC3PARAM's parameters at the hash of every name.
	names := z.names()
	wanted := map[string]string{}
	var hashes []string
	for _, n := range names {
		h := dnsutil.NSEC3Name(n, param.Salt, param.Iterations)
		wanted[h] = n
		hashes = append(hashes, h)
		if got, ok := byHash[h]; !ok || !same(got) {
			found = append(found, fmt.Sprintf("%s has no NSEC3, at %s", n, h))
		}
	}
	// None elsewhere.
	for _, h := range owners {
		if _, ok := wanted[h]; !ok {
			found = append(found, fmt.Sprintf("the NSEC3 at %s is the hash of no name of the zone", h))
		}
	}
	// The chain in hash order: base32hex keeps the octets' order.
	slices.Sort(hashes)
	for i, h := range hashes {
		n, ok := byHash[h]
		if !ok {
			continue
		}
		if next := hashes[(i+1)%len(hashes)]; !strings.EqualFold(n.NextDomain, next) {
			found = append(found, fmt.Sprintf("the NSEC3 chain breaks at %s: its next hashed owner name is %s, the next NSEC3's %s", h,
				strings.ToUpper(n.NextDomain), next))
		}
		want := z.typesAt(wanted[h])
		if len(want) > 0 {
			want = append(want, dns.TypeRRSIG)
		}
		if got := sortedTypes(n.TypeBitMap); !slices.Equal(got, sortedTypes(want)) {
			found = append(found, fmt.Sprintf("the NSEC3 at %s lists %s, not %s", h, typesText(got), typesText(sortedTypes(want))))
		}
	}
	return found
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, m := range info.Deps {
			if m.Path == "codeberg.org/miekg/dns" {
				return m.Version
			}
		}
	}
	return "(unknown)"
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: miekg-agrees <DNSSEC_EXPORT_DIR>/dnssec")
		os.Exit(2)
	}
	dir := os.Args[1]
	f, err := os.Open(filepath.Join(dir, "cases.tsv"))
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	header := strings.Split(sc.Text(), "\t")
	col := map[string]int{}
	for i, h := range header {
		col[h] = i
	}
	problems, accepted, refused, zones, nsec3 := 0, 0, 0, 0, 0
	algorithms := map[string]bool{}
	fail := func(format string, a ...any) {
		problems++
		fmt.Printf("FAIL "+format+"\n", a...)
	}
	for sc.Scan() {
		row := strings.Split(sc.Text(), "\t")
		if len(row) < len(header) {
			continue
		}
		label, tamper, page := row[col["case"]], row[col["tamper"]], row[col["page"]]
		zones++
		algorithms[row[col["algorithm"]]] = true
		if i, ok := col["denial"]; ok && row[i] == "nsec3" {
			nsec3++
		}
		now, err := time.Parse("20060102150405", row[col["now"]])
		if err != nil {
			fail("%s: the validator's time: %v", label, err)
			continue
		}
		z, err := readZone(filepath.Join(dir, label+".zone"))
		if err != nil {
			fail("%s: the zone does not parse: %v", label, err)
			continue
		}
		dsText, err := os.ReadFile(filepath.Join(dir, label+".ds"))
		if err != nil {
			fail("%s: %v", label, err)
			continue
		}
		rr, err := dns.New(strings.TrimSpace(string(dsText)))
		ds, isDS := rr.(*dns.DS)
		if err != nil || !isDS {
			fail("%s: the DS does not parse: %v", label, err)
			continue
		}
		found := check(z, ds, now)
		switch {
		case page == "secure" && len(found) == 0:
			accepted++
			fmt.Printf("ok %s: accepts, as /dnssec finds it\n", label)
		case page == "secure":
			fail("%s: /dnssec finds it secure, miekg/dns refuses it: %s", label, strings.Join(found, "; "))
		case len(found) == 0:
			fail("%s: /dnssec refuses it at %s, miekg/dns accepts it", label, page)
		case !strings.HasPrefix(found[0], reasons[tamper]) || reasons[tamper] == "":
			fail("%s: refused, as /dnssec refuses it, but for %q, not %q", label, found[0], reasons[tamper])
		default:
			refused++
			fmt.Printf("ok %s: refuses (%s)\n", label, found[0])
		}
	}
	if zones == 0 {
		fmt.Println("FAIL nothing to check")
		os.Exit(1)
	}
	fmt.Printf("%d zones, %d failed\n", zones, problems)
	if problems > 0 {
		os.Exit(1)
	}
	var algs []string
	for a := range algorithms {
		algs = append(algs, a)
	}
	slices.SortFunc(algs, func(a, b string) int { x, _ := strconv.Atoi(a); y, _ := strconv.Atoi(b); return x - y })
	fmt.Printf("miekg/dns %s agrees with /dnssec on %d zones of algorithms %s, %d of them with NSEC3: %d accepted, "+
		"%d refused for the reason pinned\n", version(), zones, strings.Join(algs, ", "), nsec3, accepted, refused)
}
