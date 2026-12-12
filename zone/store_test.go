package zone

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestStore_RefusesZoneWhoseNameCollides(t *testing.T) {
	ctx := context.Background()
	store := NewConfigMapStore(newFakeKube(), "cert-manager")

	h, err := store.Load(ctx, "a-b.nl")
	if err != nil {
		t.Fatal(err)
	}
	h.State.APIKeySecretRef = testSecret
	h.State.Records = []Record{{Name: "_acme-challenge.a-b.nl.", Value: "v1", TTL: 300}}
	if err := store.Save(ctx, h); err != nil {
		t.Fatal(err)
	}

	// "a.b.nl" maps to the same object name as "a-b.nl".
	if _, err := store.Load(ctx, "a.b.nl"); err == nil || !strings.Contains(err.Error(), "a-b.nl") {
		t.Fatalf("err = %v, want a collision error naming a-b.nl", err)
	}
	// The owner itself still loads, also written differently.
	if _, err := store.Load(ctx, "A-B.nl."); err != nil {
		t.Fatalf("owner load: %v", err)
	}
}

func TestStore_LongZoneNameFitsTheLabel(t *testing.T) {
	ctx := context.Background()
	store := NewConfigMapStore(newFakeKube(), "cert-manager")
	zone := strings.Repeat("a", 60) + ".example.nl"

	h, err := store.Load(ctx, zone)
	if err != nil {
		t.Fatal(err)
	}
	h.State.APIKeySecretRef = testSecret
	if err := store.Save(ctx, h); err != nil {
		t.Fatal(err)
	}
	zones, err := store.ListZones(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 1 || zones[0] != zone {
		t.Fatalf("zones = %v", zones)
	}
}

func TestLabelValue(t *testing.T) {
	if got := labelValue("example-nl"); got != "example-nl" {
		t.Fatalf("short value changed: %s", got)
	}
	long := strings.Repeat("a", 53) + "-" + strings.Repeat("b", 20)
	got := labelValue(long)
	if len(got) > 63 || strings.Contains(got, "--") {
		t.Fatalf("labelValue(%s) = %s", long, got)
	}
	if got == labelValue(long+"c") {
		t.Fatal("different long values must stay different")
	}
}

// A ConfigMap written before 0.7 has its keys under the old domain. It must
// still be found, and its next save moves it to the new keys.
func TestStore_ReadsStateWrittenByAnOlderVersion(t *testing.T) {
	ctx := context.Background()
	kube := newFakeKube()
	_, err := kube.CoreV1().ConfigMaps("cert-manager").Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "mijn-host-zone-example-nl",
			Namespace:   "cert-manager",
			Labels:      map[string]string{managedByLabel: managedByValue, "mijn-host.vanefferenonline.nl/zone": "example-nl"},
			Annotations: map[string]string{legacyZoneAnnotation: "example.nl"},
		},
		Data: map[string]string{stateKey: `{"zone":"example.nl","apiKeySecretRef":{"namespace":"cert-manager","name":"mijn-host-api-key","key":"api-key"},"records":[]}`},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	store := NewConfigMapStore(kube, "cert-manager")

	zones, err := store.ListZones(ctx)
	if err != nil || len(zones) != 1 || zones[0] != "example.nl" {
		t.Fatalf("zones = %v, err = %v", zones, err)
	}
	h, err := store.Load(ctx, "example.nl")
	if err != nil {
		t.Fatal(err)
	}
	if h.State.APIKeySecretRef != testSecret {
		t.Fatalf("state = %+v", h.State)
	}
	if err := store.Save(ctx, h); err != nil {
		t.Fatal(err)
	}
	cm, _ := kube.CoreV1().ConfigMaps("cert-manager").Get(ctx, "mijn-host-zone-example-nl", metav1.GetOptions{})
	if cm.Annotations[zoneAnnotation] != "example.nl" || cm.Annotations[legacyZoneAnnotation] != "" || cm.Labels[zoneLabel] != "example-nl" {
		t.Fatalf("after save: labels=%v annotations=%v", cm.Labels, cm.Annotations)
	}
}
