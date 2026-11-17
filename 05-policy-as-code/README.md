# 05 · Policy as code, shift-left (OPA / Conftest)

The same rules the cluster enforces at admission time, run **earlier**, on a developer laptop or in a pull request, against **Terraform plans, Kubernetes manifests and Dockerfiles**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/flow-dark.svg">
  <img alt="Policy as code: Terraform plans, Kubernetes manifests and Dockerfiles are checked by Conftest policies; violations fail fast, warnings annotate the PR, and Kyverno enforces the same intent at admission." src="diagrams/flow-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="diagrams">diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

| Domain | Denies |
|---|---|
| Terraform (`policy/terraform`) | SSH/RDP open to `0.0.0.0/0` (incl. port ranges); incomplete S3 public-access blocks; unencrypted RDS; Azure storage below TLS 1.2 or with anonymous blobs. Warns on missing `owner` tag |
| Kubernetes (`policy/kubernetes`) | Privileged, root, privilege escalation, untagged or `:latest` images (registry ports handled), hostPath, hostNetwork. Warns on missing memory limit |
| Docker (`policy/docker`) | `:latest` or unpinned base images, final stage without non-root `USER`, `ADD` from URLs, secret-looking `ENV`/`ARG` |

```bash
opa test policy -v
```

```bash
conftest test --policy policy/docker --namespace docker path/to/Dockerfile
```

```bash
terraform show -json plan.out | conftest test --policy policy/terraform --namespace terraform -
```

**Results:**
- 19 Rego unit tests pass.
- Against real repos: the [wine-quality-mlops](https://github.com/santoshmyakala/wine-quality-mlops) Dockerfile passes 6 of 6 checks.
- On the devsecops-gitops-pipeline test fixtures, Conftest flags exactly the workloads that Kyverno denies at admission (5 failures, 1 warning, compliant workload clean). That's the same intent enforced at two layers.
