package zone

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"

	"github.com/sircuri/cert-manager-webhook-mijn-host/mijnhost"
)

// DNSAPI is the part of the mijn.host client the reconciler needs.
type DNSAPI interface {
	GetRecords(ctx context.Context, zone string) ([]mijnhost.DNSRecord, error)
	PutRecords(ctx context.Context, zone string, records []mijnhost.DNSRecord) error
}

// Request describes one challenge record to present or clean up.
type Request struct {
	Zone            string // with or without trailing dot
	Name            string // FQDN of the TXT record, with or without trailing dot
	Value           string
	TTL             int
	DNSName         string
	APIKeySecretRef SecretRef
}

// Options tunes the Reconciler.
type Options struct {
	// OwnAcmeRecords makes the desired list authoritative for every
	// _acme-challenge TXT record in a zone. Default true.
	OwnAcmeRecords bool
	// MaxRecordAge drops desired records older than this on load. Default 24h.
	MaxRecordAge time.Duration
	// Serial reads the zone's SOA serial for the change check between read
	// and write. nil disables the check.
	Serial SerialReader
	// SerialRequired fails a request when the serial cannot be read instead
	// of proceeding without the check.
	SerialRequired bool
	// MaxWriteAttempts bounds how often a write is restarted because the
	// zone changed between read and write. Default 5.
	MaxWriteAttempts int
	// MaxHold bounds how long one reconcile may work while holding the zone
	// lock. It must stay below the lock's duration: after that another pod
	// may take the lock over, and two pods would write the zone at once.
	// Default 50s, which fits the default lock duration of 60s.
	MaxHold time.Duration
	// Now overrides the clock, for tests.
	Now func() time.Time
}

// DefaultMaxRecordAge is the default for Options.MaxRecordAge.
const DefaultMaxRecordAge = 24 * time.Hour

// ErrZoneChanging is returned when the zone serial kept moving between read
// and write for every attempt. cert-manager retries the request later.
var ErrZoneChanging = errors.New("zone changed externally on every write attempt")

// Reconciler performs the locked read-modify-write cycle for a zone.
type Reconciler struct {
	lock   Locker
	store  Store
	newAPI func(apiKey string) DNSAPI
	apiKey func(ctx context.Context, ref SecretRef) (string, error)
	opts   Options
}

// NewReconciler wires a Reconciler. newAPI builds a mijn.host client for an
// API key; apiKey resolves a SecretRef to that key.
func NewReconciler(lock Locker, store Store, newAPI func(apiKey string) DNSAPI, apiKey func(context.Context, SecretRef) (string, error), opts Options) *Reconciler {
	if opts.MaxRecordAge <= 0 {
		opts.MaxRecordAge = DefaultMaxRecordAge
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxWriteAttempts <= 0 {
		opts.MaxWriteAttempts = 5
	}
	if opts.MaxHold <= 0 {
		opts.MaxHold = DefaultLockDuration - LockMargin
	}
	return &Reconciler{lock: lock, store: store, newAPI: newAPI, apiKey: apiKey, opts: opts}
}

// CacheWaitError is returned by Present when the record is written but a
// previous challenge record with the same name was removed so recently that
// resolvers, Let's Encrypt's among them, may still answer with the old value.
//
// This happens for a certificate that covers both a name and its wildcard
// (dashboard.example.nl and *.dashboard.example.nl): both challenges use the
// same record name, and cert-manager handles them one after the other. If
// Let's Encrypt checked the second one while it still remembered the first
// answer, it would see the old value and fail the order. Returning an error
// keeps cert-manager from asking Let's Encrypt yet; it calls Present again
// later, which finds the record in place and succeeds once the wait is over.
type CacheWaitError struct {
	Name      string
	Previous  string
	Remaining time.Duration
}

func (e *CacheWaitError) Error() string {
	return fmt.Sprintf("record %s is written, but the previous challenge value %s for the same name was removed less than its TTL ago "+
		"and may still be cached by resolvers; waiting %s before Let's Encrypt may check, cert-manager retries automatically",
		strings.TrimSuffix(e.Name, "."), e.Previous, e.Remaining.Round(time.Second))
}

// Present makes sure the record is listed as desired and present in the zone.
// A repeated Present for the same record re-checks the zone, so a record that
// an earlier stale write lost is written again. The record is always written
// first; a *CacheWaitError afterwards only delays the validation.
func (r *Reconciler) Present(ctx context.Context, req Request) error {
	name := AbsoluteName(req.Name, req.Zone)
	var wait *CacheWaitError
	err := r.reconcile(ctx, "present", req.Zone, &req.APIKeySecretRef, func(st *State) []Key {
		wait = r.cacheWait(st, name, req.Value)
		for i := range st.Records {
			if st.Records[i].Name == name && st.Records[i].Value == req.Value {
				st.Records[i].TTL = req.TTL
				return nil
			}
		}
		st.Records = append(st.Records, Record{
			Name:    name,
			Value:   req.Value,
			TTL:     req.TTL,
			AddedAt: r.opts.Now(),
			DNSName: req.DNSName,
		})
		return nil
	})
	if err != nil {
		return err
	}
	if wait != nil {
		logr.FromContextOrDiscard(ctx).Info("record in place, waiting for the cached previous value to expire before validation",
			"previous", wait.Previous, "remaining", wait.Remaining.Round(time.Second))
		return wait
	}
	return nil
}

// cacheWait reports the longest wait for a removed record with the same
// name but another value that resolvers may still have cached.
func (r *Reconciler) cacheWait(st *State, name, value string) *CacheWaitError {
	now := r.opts.Now()
	var wait *CacheWaitError
	for _, rm := range st.Removed {
		if rm.Name != name || rm.Value == value {
			continue
		}
		remaining := rm.cachedUntil().Sub(now)
		if remaining > 0 && (wait == nil || remaining > wait.Remaining) {
			wait = &CacheWaitError{Name: name, Previous: rm.Value, Remaining: remaining}
		}
	}
	return wait
}

// CleanUp removes the record from the desired list and from the zone.
// Removing a record that is not listed is not an error.
func (r *Reconciler) CleanUp(ctx context.Context, req Request) error {
	name := AbsoluteName(req.Name, req.Zone)
	return r.reconcile(ctx, "cleanup", req.Zone, &req.APIKeySecretRef, func(st *State) []Key {
		kept := st.Records[:0]
		for _, rec := range st.Records {
			if rec.Name == name && rec.Value == req.Value {
				st.Removed = append(st.Removed, Removal{Name: name, Value: rec.Value, TTL: rec.TTL, RemovedAt: r.opts.Now()})
				continue
			}
			kept = append(kept, rec)
		}
		st.Records = kept
		return []Key{{Name: name, Value: req.Value}}
	})
}

// Sweep reconciles every zone that has state without changing the desired
// list. It removes leftovers, expired records, and repairs lost ones. Zones
// whose lock is held or whose API key cannot be read are logged and skipped.
func (r *Reconciler) Sweep(ctx context.Context) error {
	log := logr.FromContextOrDiscard(ctx)
	zones, err := r.store.ListZones(ctx)
	if err != nil {
		return err
	}
	log.Info("sweep started", "zones", zones)
	var errs []error
	for _, zone := range zones {
		if err := r.reconcile(ctx, "sweep", zone, nil, func(*State) []Key { return nil }); err != nil {
			log.Error(err, "sweep of zone failed", "zone", zone)
			errs = append(errs, fmt.Errorf("zone %s: %w", zone, err))
		}
	}
	log.Info("sweep finished", "zones", len(zones), "failed", len(errs))
	return errors.Join(errs...)
}

// reconcile is the single write path: lock, load, mutate, save, GET, compute,
// PUT if needed, unlock. secretRef is stored with the state when given and
// taken from the stored state otherwise (sweep).
func (r *Reconciler) reconcile(ctx context.Context, op, zone string, secretRef *SecretRef, mutate func(*State) []Key) error {
	zone = strings.TrimSuffix(zone, ".")
	log := logr.FromContextOrDiscard(ctx).WithValues("op", op)
	if op == "sweep" {
		// Requests already carry the zone from the solver; sweeps do not.
		log = log.WithValues("zone", zone)
	}
	ctx = logr.NewContext(ctx, log)

	release, err := r.lock.Acquire(ctx, zone)
	if err != nil {
		return err
	}
	defer release()
	// Stop working before the lock can expire under us. A slow mijn.host
	// API (30s per call, several calls per attempt) could otherwise keep a
	// sweep busy long after another pod was allowed to take the lock.
	ctx, cancel := context.WithTimeout(ctx, r.opts.MaxHold)
	defer cancel()

	h, err := r.store.Load(ctx, zone)
	if err != nil {
		return err
	}
	if secretRef != nil {
		h.State.APIKeySecretRef = *secretRef
	}
	if h.State.APIKeySecretRef.Name == "" {
		return fmt.Errorf("zone %s has no API key reference stored; it is reconciled on the next challenge", zone)
	}

	before := len(h.State.Records)
	expired := r.dropExpired(&h.State)
	r.dropForgottenRemovals(&h.State)
	remove := mutate(&h.State)
	log.Info("zone state", "records", len(h.State.Records), "before", before, "expired", len(expired), "apiKeySecret", h.State.APIKeySecretRef.String())
	if len(expired) > 0 {
		log.Info("zone state dropped records older than max age", "maxAge", r.opts.MaxRecordAge, "records", Describe(expired))
	}
	if err := r.store.Save(ctx, h); err != nil {
		return err
	}

	apiKey, err := r.apiKey(ctx, h.State.APIKeySecretRef)
	if err != nil {
		return fmt.Errorf("read API key %s: %w", h.State.APIKeySecretRef.String(), err)
	}
	api := r.newAPI(apiKey)
	desired := desiredRecords(h.State)

	for attempt := 1; attempt <= r.opts.MaxWriteAttempts; attempt++ {
		before, checkable := r.readSerial(ctx, zone, "before read")
		if r.opts.SerialRequired && !checkable {
			return fmt.Errorf("zone %s: %w", zone, ErrSerialUnavailable)
		}

		current, err := ReadZone(ctx, api, zone)
		if err != nil {
			return err
		}
		payload, diff := ComputePayload(current, desired, remove, removedKeys(h.State), r.opts.OwnAcmeRecords)
		if !diff.Changed() {
			log.Info("zone in sync, no write needed", "challengeRecords", diff.Kept, "serial", before)
			return nil
		}
		if len(payload) == 0 {
			// mijn.host rejects a PUT without records and has no call to
			// delete a single record, so the last challenge record of a
			// parked domain can only go by putting something else in its
			// place. The placeholder is an ordinary record from then on.
			placeholder := Placeholder(zone, r.opts.Now())
			log.Info("zone would be empty, writing a placeholder record instead", "placeholder", Describe([]mijnhost.DNSRecord{placeholder}))
			payload = append(payload, placeholder)
		}

		if checkable {
			// The atomic check: if the zone changed since we read it, our
			// upload was built from an outdated copy. Start over.
			now, ok := r.readSerial(ctx, zone, "before write")
			if ok && now != before {
				log.Info("zone changed externally between read and write, starting over",
					"attempt", attempt, "serialAtRead", before, "serialNow", now)
				continue
			}
			if !ok && r.opts.SerialRequired {
				return fmt.Errorf("zone %s: %w", zone, ErrSerialUnavailable)
			}
		}

		log.Info("zone write", "attempt", attempt, "add", Describe(diff.Add), "remove", Describe(diff.Remove),
			"keep", diff.Kept, "total", len(payload), "serial", before)
		// No wait for the serial to advance after our own write: mijn.host
		// publishes the zone about a minute after a PUT, far beyond the
		// request budget. The next operation on the zone sees the serial
		// move between its read and write at worst once and simply re-reads.
		return api.PutRecords(ctx, zone, payload)
	}
	log.Error(ErrZoneChanging, "giving up for now, cert-manager will retry", "attempts", r.opts.MaxWriteAttempts)
	return fmt.Errorf("zone %s: %w", zone, ErrZoneChanging)
}

// readSerial reads the zone serial when a SerialReader is configured. The
// second result is false when the check is disabled or no nameserver
// answered; the caller then proceeds without the check (unless required).
func (r *Reconciler) readSerial(ctx context.Context, zone, when string) (uint32, bool) {
	if r.opts.Serial == nil {
		return 0, false
	}
	serial, err := r.opts.Serial.Serial(ctx, zone)
	if err != nil {
		logr.FromContextOrDiscard(ctx).Info("zone serial check skipped", "when", when, "reason", err.Error())
		return 0, false
	}
	return serial, true
}

func (r *Reconciler) dropExpired(st *State) []mijnhost.DNSRecord {
	cutoff := r.opts.Now().Add(-r.opts.MaxRecordAge)
	var expired []mijnhost.DNSRecord
	kept := st.Records[:0]
	for _, rec := range st.Records {
		if !rec.AddedAt.IsZero() && rec.AddedAt.Before(cutoff) {
			expired = append(expired, mijnhost.DNSRecord{Type: "TXT", Name: rec.Name, Value: rec.Value, TTL: rec.TTL})
			continue
		}
		kept = append(kept, rec)
	}
	st.Records = kept
	return expired
}

// dropForgottenRemovals forgets removed records no resolver can still have
// cached.
func (r *Reconciler) dropForgottenRemovals(st *State) {
	now := r.opts.Now()
	kept := st.Removed[:0]
	for _, rm := range st.Removed {
		if now.Before(rm.cachedUntil()) {
			kept = append(kept, rm)
		}
	}
	st.Removed = kept
}

// removedKeys lists the records CleanUp took away and still remembers.
func removedKeys(st State) []Key {
	out := make([]Key, 0, len(st.Removed))
	for _, rm := range st.Removed {
		out = append(out, Key{Name: rm.Name, Value: rm.Value})
	}
	return out
}

func desiredRecords(st State) []mijnhost.DNSRecord {
	out := make([]mijnhost.DNSRecord, 0, len(st.Records))
	for _, rec := range st.Records {
		out = append(out, mijnhost.DNSRecord{Type: "TXT", Name: rec.Name, Value: rec.Value, TTL: rec.TTL})
	}
	return out
}

// ReadZone reads the zone. A domain can legitimately have no records of
// its own (a parked domain: mijn.host serves SOA and NS itself and does not
// list them), but an empty answer can also be a glitch, and a PUT built from
// a glitched read would wipe the zone. So an empty read is read once more
// and only trusted when the second read agrees. Every caller that builds a
// PUT from a read must read through this function.
func ReadZone(ctx context.Context, api DNSAPI, zone string) ([]mijnhost.DNSRecord, error) {
	current, err := api.GetRecords(ctx, zone)
	if err != nil || hasOwnRecords(current) {
		return current, err
	}
	log := logr.FromContextOrDiscard(ctx)
	log.Info("zone has no records of its own, reading again to confirm")
	current, err = api.GetRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	if hasOwnRecords(current) {
		log.Info("second read returned records, the empty read was a glitch", "records", len(current))
	} else {
		log.Info("zone confirmed empty apart from challenge records")
	}
	return current, nil
}

// hasOwnRecords reports whether the zone holds any record that is not a
// challenge record.
func hasOwnRecords(records []mijnhost.DNSRecord) bool {
	for _, r := range records {
		if !IsChallengeRecord(r) {
			return true
		}
	}
	return false
}
