# How the webhook works

You do not need this page to use the webhook. It explains what happens
behind the scenes, for when you want to understand or debug it.

## Every change rewrites the whole zone

The mijn.host API has no call to add or delete one DNS record. It only has
"give me all records of the zone" (GET) and "replace all records of the
zone" (PUT). So adding one challenge record means: read the whole zone, add
the record, upload the whole zone. On top of that, a GET shortly after a PUT
can still return the zone as it was before the PUT.

To make that safe the webhook:

- **Locks each zone** with a Kubernetes Lease (`mijn-host-zone-<zone>` in
  the release namespace) while it reads and writes. Only one webhook pod
  writes a zone at a time, however many replicas run. A pod stops working
  10 seconds before its lock could expire, so the lock is never taken over
  while its holder still writes.
- **Remembers what it wants** in a ConfigMap per zone (same name). Every
  upload is built from the non-challenge records mijn.host returned plus
  exactly the challenge records in that ConfigMap. A stale read can neither
  drop a record that is still needed nor bring back one that was removed.
- **Reads an empty zone twice.** An empty answer can be a glitch, and an
  upload built from it would wipe the zone.
- **Checks the zone serial** (DNS's own version number, read from the
  mijn.host nameservers) just before the read and again just before the
  write. If it moved, someone changed the zone in the meantime, so the
  webhook throws its upload away and starts over. mijn.host publishes a zone
  to its nameservers about a minute after a write, so this narrows the
  window for conflicts with manual edits; it does not close it.
- **Sweeps every known zone** at startup and every 15 minutes. Leftover
  `_acme-challenge` records from crashes are removed and lost records are
  written again.
- **Never uploads an empty zone.** mijn.host refuses that, so when the last
  challenge record of a zone without other records goes, the webhook writes
  a TXT record `_placeholder.<zone>` with the date instead.

Because the ConfigMap is the only truth for `_acme-challenge` TXT records in
a managed zone, another ACME client that uses the same zone would have its
records removed. Set `zone.ownAcmeRecords=false` in that case; leftovers are
then no longer cleaned up.

With cert-manager's `cnameStrategy: Follow`, the challenge record lives
under the CNAME target, which can have any name. The webhook treats such a
record as its own only when name and value match exactly what it wrote, so
other records under that name are never touched.

Inspect the state:

```bash
kubectl get lease,configmap -n cert-manager -l app.kubernetes.io/managed-by=mijn-host-webhook
kubectl get configmap -n cert-manager mijn-host-zone-example-com -o jsonpath='{.data.state}' | jq
```

## A name and its wildcard in one certificate

A certificate for both `example.com` and `*.example.com` takes up to about
`ttl` seconds longer than one for a single name. Both challenges use the
same record, `_acme-challenge.example.com`, and cert-manager handles them one
after the other. Let's Encrypt remembers the first answer for `ttl` seconds,
so if it checked the second challenge sooner it would see the old value and
fail with `Incorrect TXT record ... found`. The webhook writes the second
record right away, but answers cert-manager with "waiting" until the old
value can no longer be cached. cert-manager retries by itself. The challenge
shows the wait as its reason, and the webhook logs
`challenge request waiting`.

## Following a challenge in the logs

Every request logs its start, each step and its outcome:

```
challenge request received action=Present dnsName=example.com fqdn=_acme-challenge.example.com zone=example.com namespace=cert-manager pod=… challenge=apps/wildcard-example-com-1-… wildcard=true issuer=ClusterIssuer/letsencrypt-prod order=… certificateRequest=… certificate=apps/wildcard-example-com
zone lock acquired op=present zone=example.com lease=mijn-host-zone-example-com waited=0s
zone state op=present zone=example.com records=1 before=0 expired=0 apiKeySecret=cert-manager/mijn-host-api-key[api-key]
mijn.host GET op=present zone=example.com records=12 challengeRecords=0 duration=310ms
zone write op=present zone=example.com add=[_acme-challenge.example.com.=…] remove=[] keep=0 total=13
mijn.host PUT op=present zone=example.com records=13 challengeRecords=1 duration=420ms
zone lock released op=present zone=example.com lease=mijn-host-zone-example-com
challenge request done action=Present … duration=812ms
```

`namespace` is where cert-manager looks for the API key Secret: its own
namespace for a ClusterIssuer. The `challenge`, `order` and `certificate`
fields come from a best-effort lookup of the cert-manager resources behind
the request (chart value `triggerContext.enabled`). Sweeps log
`sweep started`, one line per zone (`zone in sync, no write needed` or
`zone write …`), and `sweep finished`.

```bash
kubectl logs -n cert-manager -l app.kubernetes.io/name=mijn-host-webhook --prefix -f
```

The cert-manager side (order created, challenge scheduled, propagation
check, validation) shows as Events on the Challenge and Order:
`kubectl describe challenge -A`. Events expire after an hour; the webhook
logs do not.
