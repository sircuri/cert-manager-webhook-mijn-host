# cert-manager-webhook-mijn-host

A [cert-manager](https://cert-manager.io/) DNS-01 solver for
[mijn.host](https://mijn.host/). With it cert-manager gets certificates from
Let's Encrypt for domains whose DNS is at mijn.host, including wildcard
certificates such as `*.example.com`.

> [!WARNING]
> **mijn.host cannot change a single DNS record. Every change rewrites the whole zone: all or nothing.**
>
> To add one challenge record the webhook has to read all records of your
> domain, add one, and upload the complete set again. The webhook guards
> this carefully (one writer per zone, a second read of an empty zone, a
> version check before each upload, see [how it works](docs/how-it-works.md)),
> but a wrong answer from the mijn.host API could still cost you records.
>
> - **Keep a copy of your DNS records** before you start.
> - Test with the Let's Encrypt **staging** issuer first.
> - The webhook owns all `_acme-challenge` TXT records in the domains it
>   manages and removes ones it did not create. Another ACME client on the
>   same domain needs `zone.ownAcmeRecords=false`.
> - If a domain has no records of its own, the webhook leaves a TXT record
>   `_placeholder.<domain>` behind, because mijn.host does not accept an
>   empty zone.

## Requirements

- Kubernetes 1.21 or newer, and cluster-admin rights to install (the chart
  creates cluster-wide RBAC and an APIService). Tested on Kubernetes 1.34.
- [cert-manager](https://cert-manager.io/docs/installation/) with its CRDs
  and cainjector, installed in namespace `cert-manager`. Tested with 1.17.
- [Helm](https://helm.sh/docs/intro/install/) 3.
- A mijn.host API key (control panel, API section).
- The webhook pods must be able to reach `mijn.host` on port 443 and the
  mijn.host nameservers on port 53. Check this if you use NetworkPolicies.

## Install

**1. Install the chart** with your API key and the email address for your
Let's Encrypt account:

```bash
helm repo add mijn-host https://sircuri.github.io/cert-manager-webhook-mijn-host
helm install mijn-host-webhook mijn-host/mijn-host-webhook \
  --namespace cert-manager \
  --set apiKey.value=<your mijn.host API key> \
  --set letsencrypt.email=<your email>
```

This creates the API key Secret and two ClusterIssuers, `letsencrypt-staging`
and `letsencrypt-prod`.

**2. Request a certificate**, first with the staging issuer:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: example-com
  namespace: default
spec:
  secretName: example-com-tls
  issuerRef:
    kind: ClusterIssuer
    name: letsencrypt-staging
  dnsNames:
    - "example.com"
    - "*.example.com"
```

**3. Check it.** It takes a few minutes; a name together with its wildcard
takes a few minutes longer.

```bash
kubectl get certificate -n default
```

Once it is `Ready`, switch `issuerRef.name` to `letsencrypt-prod`.

### Your own Secret or ClusterIssuer

You do not have to give the chart your API key or let it create issuers.

- **Own Secret:** leave out `apiKey.value` and create the Secret yourself in
  namespace `cert-manager`, named `mijn-host-api-key` with key `api-key` (or
  set `apiKey.secretName` and `apiKey.key`). The webhook may read only that
  one Secret.
- **Own ClusterIssuer:** leave out `letsencrypt.email` and use this solver:

  ```yaml
  solvers:
    - dns01:
        webhook:
          groupName: acme.mijn-host.nextstackit.nl
          solverName: mijn-host
          config:
            apiKeySecretRef:
              name: mijn-host-api-key   # must match apiKey.secretName
              key: api-key              # must match apiKey.key
            ttl: 300
  ```

  Use a ClusterIssuer, not a namespaced Issuer: for an Issuer cert-manager
  looks for the Secret in the Issuer's own namespace, where the webhook may
  not read it.

`helm install` prints these steps for your settings as well.

## Settings

The most used chart values; [values.yaml](deploy/mijn-host-webhook/values.yaml)
explains all of them.

| Value | Default | Description |
|-------|---------|-------------|
| `apiKey.value` | empty | API key. When set, the chart creates the Secret. |
| `apiKey.secretName` / `apiKey.key` | `mijn-host-api-key` / `api-key` | Secret the webhook reads the key from, in `cert-manager`. |
| `letsencrypt.email` | empty | When set, the chart creates the Let's Encrypt ClusterIssuers. |
| `letsencrypt.staging.enabled` / `.production.enabled` | `true` | Which of the two issuers to create. |
| `letsencrypt.ttl` | `300` | TTL in seconds of the challenge record. |
| `zone.ownAcmeRecords` | `true` | Remove `_acme-challenge` records the webhook did not create. |
| `replicaCount` | `2` | Keep at least 2, see below. |

## Troubleshooting

Start with the webhook logs; every step of every request is logged:

```bash
kubectl logs -n cert-manager -l app.kubernetes.io/name=mijn-host-webhook --prefix -f
kubectl describe challenge -A
```

- **`secrets "…" is forbidden`**: the Issuer points at a Secret the webhook
  may not read. Use a ClusterIssuer and the Secret name from
  `apiKey.secretName`.
- **`mijn.host API status 401`**: the API key is wrong.
- **`challenge request waiting`**: normal for a name plus its wildcard;
  cert-manager retries by itself.
- **`failed calling webhook`** or Helm reporting the cluster as unreachable:
  check `kubectl get apiservice v1alpha1.acme.mijn-host.nextstackit.nl`.
  It must be `Available`. If not, check the webhook pods and its serving
  certificate: `kubectl get certificate -n cert-manager`.

## What the chart installs

You do not need to create any of this yourself.

| Resource | Where | Purpose |
|----------|-------|---------|
| Deployment (2 replicas), Service, ServiceAccount, PodDisruptionBudget | release namespace | The webhook itself. Two replicas, because while no replica runs, API discovery for the whole cluster fails. |
| Issuer (self-signed) and Certificate | release namespace | TLS certificate between the Kubernetes API server and the webhook. |
| APIService `v1alpha1.acme.mijn-host.nextstackit.nl` | cluster | Lets cert-manager call the webhook through the Kubernetes API. |
| Secret `mijn-host-api-key` | `cert-manager` | Only when `apiKey.value` is set. |
| ClusterIssuers `letsencrypt-staging`, `letsencrypt-prod` | cluster | Only when `letsencrypt.email` is set. |
| ClusterRole and binding `domain-solver` | cluster | Allows cert-manager to call the webhook. |
| ClusterRoleBinding `auth-delegator`, RoleBinding `auth-reader` | cluster, `kube-system` | Lets the webhook check who is calling it. |
| Role and binding `secret-reader` | `cert-manager` | Read access to the API key Secret only. |
| Role and binding `zone-state` | release namespace | Manage the Leases and ConfigMaps below. |
| ClusterRole and binding `trigger-context` | cluster | Read-only access to Challenges and Orders, to name the certificate in the logs. Off with `triggerContext.enabled=false`. |

While it runs, the webhook creates per DNS zone a **Lease** (the write lock)
and a **ConfigMap** (the challenge records it wants), both named
`mijn-host-zone-<zone>` in the release namespace. Helm does not know these,
so `helm uninstall` leaves them behind. Remove them with:

```bash
kubectl delete lease,configmap -n cert-manager -l app.kubernetes.io/managed-by=mijn-host-webhook
```

Upgrading from 0.6? See [upgrading](docs/upgrading.md): the API group
changed. [How it works](docs/how-it-works.md) explains the zone writes, the logs and
the wait for a name plus its wildcard. To work on the code, see
[CONTRIBUTING.md](CONTRIBUTING.md).
