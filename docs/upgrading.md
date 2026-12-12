# Upgrading

## From 0.6 to 0.7

The webhook's API group changed from `acme.mijn-host.vanefferenonline.nl` to
`acme.mijn-host.nextstackit.nl`. Every issuer that uses the webhook names
that group, so upgrade the chart and the issuers together:

1. Upgrade the chart:

   ```bash
   helm repo update
   helm upgrade mijn-host-webhook mijn-host/mijn-host-webhook -n cert-manager --reset-then-reuse-values
   ```

   Use `--reset-then-reuse-values` (Helm 3.14+), not `--reuse-values`: the
   latter skips the chart's new default values and the upgrade fails.

   Helm replaces the APIService `v1alpha1.acme.mijn-host.vanefferenonline.nl`
   with `v1alpha1.acme.mijn-host.nextstackit.nl`.

2. Point every ClusterIssuer you wrote yourself at the new group. Issuers
   the chart creates (`letsencrypt.email`) are updated by step 1.

   ```bash
   kubectl patch clusterissuer letsencrypt-prod --type=json \
     -p='[{"op":"replace","path":"/spec/acme/solvers/0/dns01/webhook/groupName","value":"acme.mijn-host.nextstackit.nl"}]'
   ```

   Adjust the solver index if the webhook is not the first solver.

Existing certificates stay valid. A renewal that runs between the two steps
fails once and is retried by cert-manager.

To keep the old group name instead, set `groupName` to
`acme.mijn-host.vanefferenonline.nl` in your values; then step 2 is not
needed.

The zone state ConfigMaps move to the new label and annotation keys on
their next write; the webhook reads the old keys until then.

Also new in 0.7: the webhook listens on port 8443, and the chart can create
the API key Secret (`apiKey.value`) and the ClusterIssuers
(`letsencrypt.email`). The value `secretName` is now `apiKey.secretName`;
the old name still works.
