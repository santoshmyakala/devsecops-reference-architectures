# 01 · GitHub-native supply chain (implemented)

Fully implemented and running in **[devsecops-gitops-pipeline](https://github.com/santoshmyakala/devsecops-gitops-pipeline)**:
- a reusable workflow: gitleaks → Semgrep → Trivy fs → build → Syft SBOM → Trivy image gate → smoke test → push → **cosign keyless sign + SBOM attestation**;
- signature-verified GitOps promotion;
- Argo CD;
- Kyverno 1.20 admission.

It's verified end to end on a kind cluster: signed images are admitted; unsigned, privileged and root workloads are denied.

```mermaid
flowchart LR
  app[App repo CI] -->|workflow_call| rw[Reusable secure-container workflow]
  rw -->|keyless OIDC| sig[(Sigstore<br/>Fulcio · Rekor)]
  rw --> ghcr[(GHCR)]
  prom[promote.yml<br/>cosign verify] --> git[(GitOps values)]
  git --> argo[Argo CD] --> k{{Kyverno<br/>verify signature}} --> pods[pods]
```

| Strength | Trade-off |
|---|---|
| No signing keys to manage; identity = workflow file | Trust anchored in GitHub + public Sigstore |
| Policy reuse via one central workflow | Callers depend on the central repo's `main` (pin to a tag for stricter control) |
