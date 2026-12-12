# Contributing

Contributions are welcome. Fork the repository, create a branch, add tests
where it makes sense, run the checks below and open a pull request.

## Unit tests

```bash
go vet ./...
go test ./...
```

CI also runs golangci-lint and `go vet -tags conformance ./...`.

## Testing the chart locally with kind

This builds the image from source and installs the chart from the checkout.

```bash
kind create cluster --name webhook-test

helm repo add jetstack https://charts.jetstack.io --force-update
helm install cert-manager jetstack/cert-manager \
  --namespace cert-manager --create-namespace --set crds.enabled=true

docker build -t mijn-host-webhook:dev .
kind load docker-image mijn-host-webhook:dev --name webhook-test

helm install mijn-host-webhook ./deploy/mijn-host-webhook \
  --namespace cert-manager \
  --set image.repository=mijn-host-webhook \
  --set image.tag=dev \
  --set image.pullPolicy=Never \
  --set apiKey.value=<your mijn.host API key> \
  --set letsencrypt.email=<your email>

kubectl apply -f examples/certificate.yaml   # edit the names first
kubectl get certificate,challenges -A
```

Use a domain whose DNS records you can afford to lose, and the staging
issuer. Clean up with `kind delete cluster --name webhook-test`.

## Conformance tests

cert-manager's DNS-01 conformance suite runs `Present` and `CleanUp` against
the real mijn.host API. Use a dedicated test domain, never one with important
records.

1. Copy `testdata/mijn-host/secret.yaml.template` to `secret.yaml` and
   `config.json.template` to `config.json`, and put your API key in the
   Secret. Both files are gitignored.
2. Put the envtest binaries (etcd, kube-apiserver, kubectl) on your `PATH`:

   ```bash
   export PATH="$(go run sigs.k8s.io/controller-runtime/tools/setup-envtest@latest use -p path):$PATH"
   ```

3. Run the suite:

   ```bash
   TEST_ZONE_NAME=yourtestdomain.nl. go test -tags=conformance -v -run TestConformance .
   ```

## Public Go API

The `mijnhost-dns` tool (repo `agent-toolset`) imports these packages to
write zones the same way the webhook does. Keep these exports stable:

- `mijnhost.NewClient`, `Client.ListDomains`, `Client.GetRecords`,
  `Client.PutRecords`, `mijnhost.DNSRecord`
- `zone.ReadZone`: the read with the second look at an empty zone
- `zone.NewLeaseLock`, `zone.LeaseLockOptions`: the per-zone write lock
  shared with the webhook
- `zone.NewDNSSerialReader`: the SOA serial check
- `zone.Placeholder`: the record written instead of an empty zone

## Releasing

Push a tag `vX.Y.Z`. The release workflow tests, builds the multi-arch image
to `ghcr.io/sircuri/cert-manager-webhook-mijn-host` and publishes the chart
to the Helm repository on GitHub Pages, both with version `X.Y.Z`.
