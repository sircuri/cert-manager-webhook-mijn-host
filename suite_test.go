//go:build conformance

package main

import (
	"os"
	"strings"
	"testing"
	"time"

	dns "github.com/cert-manager/cert-manager/test/acme"
)

// TestConformance runs cert-manager's DNS-01 conformance suite against the
// real mijn.host API. It needs a zone on the account whose records may be
// rewritten, an API key in testdata/mijn-host, and the envtest binaries
// (see CONTRIBUTING.md).
func TestConformance(t *testing.T) {
	zone := os.Getenv("TEST_ZONE_NAME")
	if zone == "" {
		t.Skip("TEST_ZONE_NAME not set, skipping conformance tests")
	}
	if !strings.HasSuffix(zone, ".") {
		zone += "."
	}

	solver := newSolver(Settings{
		PodName:         "conformance",
		Namespace:       "default", // zone Leases and ConfigMaps; exists in envtest
		OwnAcmeRecords:  true,
		SweepInterval:   0,
		MaxRecordAge:    time.Hour,
		LockWaitTimeout: 25 * time.Second,
		LockDuration:    60 * time.Second,
		SerialCheck:     serialCheckBestEffort,
	})

	fixture := dns.NewFixture(solver,
		dns.SetResolvedZone(zone),
		// The webhook only manages records under _acme-challenge; the
		// suite's default name would be passed through as a normal record.
		dns.SetResolvedFQDN("_acme-challenge.cert-manager-dns01-tests."+zone),
		dns.SetAllowAmbientCredentials(false),
		dns.SetManifestPath("testdata/mijn-host"),
		// mijn.host publishes a zone to its nameservers about a minute
		// after a write.
		dns.SetPropagationLimit(5*time.Minute),
	)
	fixture.RunConformance(t)
}
