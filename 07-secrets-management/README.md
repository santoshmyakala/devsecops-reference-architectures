# 07 · Secrets management without static credentials

Three layers: **keep secrets out of git** (pre-commit + CI scanning), **keep them in a managed vault** (AWS Secrets Manager / Azure Key Vault), and **deliver them into the cluster with workload identity** (External Secrets Operator), so nothing in the cluster holds a cloud credential.

```mermaid
flowchart LR
  dev([Developer]) -->|pre-commit gitleaks| repo[(Git)]
  repo -->|CI gitleaks full history| ci[CI]
  subgraph cloud[Cloud]
    sm[(AWS Secrets Manager)]
    kv[(Azure Key Vault)]
  end
  subgraph k8s[Kubernetes]
    eso[External Secrets Operator<br/>IRSA / Pod Identity · Entra Workload ID] --> ks[K8s Secret<br/>owned + refreshed hourly]
    ks --> pod[wine-quality-api]
  end
  eso -->|federated token, no keys| sm & kv
```

| File | Purpose |
|---|---|
| `aws/cluster-secret-store.yaml` | Secrets Manager store authenticated via the operator's service-account token; usable only from `wine-dev`/`wine-prod` |
| `azure/cluster-secret-store.yaml` | Key Vault store using Workload ID |
| `external-secret.yaml` | Same app manifest on both clouds; hourly refresh picks up rotation |
| `.pre-commit-config.yaml` | gitleaks + private-key detection before commit |

**Validation:** manifests are checked with kubeconform against the published External Secrets `v1` CRD schemas (3 of 3 valid).

**Rotation:** rotate in the vault (Secrets Manager rotation Lambda / Key Vault rotation policy). ESO refreshes within `refreshInterval`, and pods read env from the Secret on restart or volume mounts update live.
