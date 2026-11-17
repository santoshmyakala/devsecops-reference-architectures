# 01 · GitHub-native supply chain (implemented)

Fully implemented and running in **[devsecops-gitops-pipeline](https://github.com/santoshmyakala/devsecops-gitops-pipeline)**:
- a reusable workflow: gitleaks → Semgrep → Trivy fs → build → Syft SBOM → Trivy image gate → smoke test → push → **cosign keyless sign + SBOM attestation**;
- signature-verified GitOps promotion;
- Argo CD;
- Kyverno 1.20 admission.

It's verified end to end on a kind cluster: signed images are admitted; unsigned, privileged and root workloads are denied.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/flow-dark.svg">
  <img alt="GitHub-native: app CI calls the reusable secure-container workflow, which signs keylessly via Sigstore and pushes to GHCR; promote.yml verifies the signature and updates GitOps values; Argo CD syncs and Kyverno admits only signed pods." src="diagrams/flow-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="diagrams">diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

| Strength | Trade-off |
|---|---|
| No signing keys to manage; identity = workflow file | Trust anchored in GitHub + public Sigstore |
| Policy reuse via one central workflow | Callers depend on the central repo's `main` (pin to a tag for stricter control) |
