# Kubernetes CronJob

These manifests run the bot each 15 minutes as a CronJob. They use the image of release 0.1.0, pinned by its digest.

| File | Content |
| --- | --- |
| `namespace.yaml` | The namespace `tocsin` with the Pod Security level `restricted` |
| `storage.yaml` | A PersistentVolumeClaim for `history.json` |
| `config.toml` | The settings. Kustomize makes the ConfigMap `tocsin-config` from this file. |
| `cronjob.yaml` | The CronJob |
| `alert-rule.yaml` | A PrometheusRule that fires when the bot had no successful run in the last hour |

## Install

1. Put your keywords and packages in `config.toml`.
2. If the cluster does not have the Prometheus Operator, remove `alert-rule.yaml` from `kustomization.yaml`.
3. Apply the manifests:

   ```bash
   kubectl apply -k examples/kubernetes
   ```

4. Make the Secret. `GITHUB_TOKEN` is optional, but 4 runs each hour can use more than the 60 requests that GitHub permits without a token.

   ```bash
   kubectl -n tocsin create secret generic tocsin \
     --from-literal=SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... \
     --from-literal=GITHUB_TOKEN=...
   ```

   For production, make this Secret with your secret tool, for example External Secrets or Sealed Secrets.

5. Do one run and read its log:

   ```bash
   kubectl -n tocsin create job first-run --from=cronjob/tocsin
   kubectl -n tocsin logs -f job/first-run
   ```

The first run has no `history.json`, so it posts a digest with the items of the last 3 days.

## Notes

- `concurrencyPolicy: Forbid` prevents two runs that use `history.json` at the same time. Do not change it.
- The volume is `ReadWriteOnce`. If a run starts on a different node, the volume moves with it. In a cluster with more than one zone, the pod can only run in the zone of the volume.
- The container has a read-only root file system and no privileges. It writes only to `/data`.
- The bot needs outbound HTTPS to its sources and to `hooks.slack.com`. If the namespace has a default-deny NetworkPolicy, add an egress rule.
- The alert rule needs kube-state-metrics. Send the alert to a different channel than the digest, or to the same channel through a different tool.
- To use a new release, change the tag and the digest in `cronjob.yaml`. Check the signature first, see the main README.
