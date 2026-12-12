// Package zone serializes and reconciles DNS-01 challenge records per zone.
//
// It combines three things:
//   - a per-zone lock backed by a Kubernetes Lease, so only one webhook pod
//     writes a zone at a time (see lock.go);
//   - a per-zone ConfigMap that records which challenge TXT records the
//     webhook currently wants present (see store.go);
//   - a payload rule that turns "what mijn.host returned" plus "what we want"
//     into the full zone to upload (this file).
//
// Together they make the full-zone PUT of the mijn.host API safe even though
// its reads can be stale.
package zone

import (
	"sort"
	"strings"
	"time"

	"github.com/sircuri/cert-manager-webhook-mijn-host/mijnhost"
)

// ChallengePrefix is the label ACME DNS-01 challenge records live under.
const ChallengePrefix = mijnhost.ChallengePrefix

// PlaceholderLabel names the TXT record written when a zone would otherwise
// be left without any record.
const PlaceholderLabel = "_placeholder"

// PlaceholderTTL is the TTL of the placeholder record: one day. Nothing looks
// the record up, so its TTL does not matter beyond being accepted.
const PlaceholderTTL = 86400

// Key identifies a challenge record: absolute name (with trailing dot) plus
// value. Several values can coexist under one name.
type Key struct {
	Name  string
	Value string
}

// IsChallengeRecord reports whether r is an ACME DNS-01 challenge record.
func IsChallengeRecord(r mijnhost.DNSRecord) bool { return mijnhost.IsChallengeRecord(r) }

// Diff describes what a PUT changes among the challenge records of a zone.
type Diff struct {
	Add    []mijnhost.DNSRecord
	Remove []mijnhost.DNSRecord
	Kept   int
}

// Changed reports whether a PUT is needed at all.
func (d Diff) Changed() bool { return len(d.Add) > 0 || len(d.Remove) > 0 }

// ComputePayload builds the full record set to upload.
//
// Non-challenge records from api are always passed through untouched. A
// challenge record is a TXT record under _acme-challenge, or a TXT record
// whose exact name and value are in desired or removed. The latter covers
// cert-manager's cnameStrategy Follow, where the record lives under the
// CNAME target and can have any name. removed lists records this webhook
// wrote and recently took away, so a stale read cannot bring them back.
// Names in remove alone never make a record a challenge record.
//
// With ownAll, the challenge records in the result are exactly desired:
// anything else named _acme-challenge.* is dropped. This makes stale reads
// harmless in both directions and removes leftovers from earlier failures.
//
// Without ownAll, challenge records in api are kept unless they are listed in
// remove, and desired records missing from api are added. This preserves
// records of other ACME clients but cannot clean up leftovers, and a stale
// read can resurrect a record that was just removed.
func ComputePayload(api, desired []mijnhost.DNSRecord, remove, removed []Key, ownAll bool) ([]mijnhost.DNSRecord, Diff) {
	desired = dedupe(desired)
	wanted := make(map[Key]mijnhost.DNSRecord, len(desired))
	for _, r := range desired {
		wanted[Key{r.Name, r.Value}] = r
	}
	dropping := make(map[Key]bool, len(remove)+len(removed))
	for _, k := range remove {
		dropping[k] = true
	}
	ours := make(map[Key]bool, len(removed))
	for _, k := range removed {
		dropping[k] = true
		ours[k] = true
	}
	isChallenge := func(r mijnhost.DNSRecord) bool {
		k := Key{r.Name, r.Value}
		return IsChallengeRecord(r) || (r.Type == "TXT" && (wanted[k].Name != "" || ours[k]))
	}

	var diff Diff
	payload := make([]mijnhost.DNSRecord, 0, len(api)+len(desired))
	present := make(map[Key]bool, len(api))

	for _, r := range api {
		if !isChallenge(r) {
			payload = append(payload, r)
			continue
		}
		k := Key{r.Name, r.Value}
		if present[k] {
			continue // duplicate in API response, collapse it
		}
		present[k] = true
		switch {
		case wanted[k].Name != "":
			payload = append(payload, wanted[k])
			diff.Kept++
		case ownAll || dropping[k]:
			diff.Remove = append(diff.Remove, r)
		default:
			payload = append(payload, r)
			diff.Kept++
		}
	}
	for _, r := range desired {
		if !present[Key{r.Name, r.Value}] {
			payload = append(payload, r)
			diff.Add = append(diff.Add, r)
		}
	}
	return payload, diff
}

func dedupe(records []mijnhost.DNSRecord) []mijnhost.DNSRecord {
	seen := make(map[Key]bool, len(records))
	out := make([]mijnhost.DNSRecord, 0, len(records))
	for _, r := range records {
		k := Key{r.Name, r.Value}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}

// Placeholder returns the record that keeps a zone from being uploaded
// empty, valued with the date it was written.
func Placeholder(zone string, now time.Time) mijnhost.DNSRecord {
	return mijnhost.DNSRecord{Type: "TXT", Name: AbsoluteName(PlaceholderLabel, zone), Value: now.UTC().Format("2006-01-02"), TTL: PlaceholderTTL}
}

// Describe renders records as "name=value" strings for log output.
func Describe(records []mijnhost.DNSRecord) []string {
	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r.Name+"="+r.Value)
	}
	sort.Strings(out)
	return out
}

// AbsoluteName returns the FQDN form (with trailing dot) of name relative to
// zone, matching how the mijn.host API stores names. name may already be
// absolute or relative to the zone, with or without a trailing dot.
func AbsoluteName(name, zone string) string {
	name = strings.TrimSuffix(name, ".")
	zone = strings.TrimSuffix(zone, ".")
	if name == "" || name == "@" {
		return zone + "."
	}
	if name == zone || strings.HasSuffix(name, "."+zone) {
		return name + "."
	}
	return name + "." + zone + "."
}

const objectNamePrefix = "mijn-host-zone-"

// ObjectName derives a valid Kubernetes object name for a zone. Used for the
// Lease and the ConfigMap so both can be found from the zone alone.
func ObjectName(zone string) string {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	var b strings.Builder
	for _, c := range zone {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		} else {
			b.WriteRune('-')
		}
	}
	return objectNamePrefix + strings.Trim(b.String(), "-")
}
