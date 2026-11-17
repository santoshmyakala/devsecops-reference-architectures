# 07 · Secrets management without static credentials

Three layers: **keep secrets out of git** (pre-commit + CI scanning), **keep them in a managed vault** (AWS Secrets Manager / Azure Key Vault), and **deliver them into the cluster with workload identity** (External Secrets Operator), so nothing in the cluster holds a cloud credential.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/flow-dark.svg">
  <img alt="Secrets: gitleaks blocks hard-coded keys at commit and in CI; External Secrets Operator uses federated workload identity to read AWS Secrets Manager and Azure Key Vault and maintains a Kubernetes Secret consumed by the application." src="diagrams/flow-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="diagrams">diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

| File | Purpose |
|---|---|
| `aws/cluster-secret-store.yaml` | Secrets Manager store authenticated via the operator's service-account token; usable only from `wine-dev`/`wine-prod` |
| `azure/cluster-secret-store.yaml` | Key Vault store using Workload ID |
| `external-secret.yaml` | Same app manifest on both clouds; hourly refresh picks up rotation |
| `.pre-commit-config.yaml` | gitleaks + private-key detection before commit |

**Validation:** manifests are checked with kubeconform against the published External Secrets `v1` CRD schemas (3 of 3 valid).

**Rotation:** rotate in the vault (Secrets Manager rotation Lambda / Key Vault rotation policy). ESO refreshes within `refreshInterval`, and pods read env from the Secret on restart or volume mounts update live.
