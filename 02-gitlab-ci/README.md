# 02 · GitLab-native DevSecOps

GitLab ships maintained security analyzers as CI templates, and its findings appear in merge requests and the Security Dashboard. This pipeline combines them with **Sigstore keyless signing using GitLab's own OIDC tokens** and **protected environments**.

```mermaid
flowchart LR
  mr([Merge request]) --> t[unit tests]
  mr --> sast[SAST<br/>Semgrep-based]
  mr --> sd[Secret Detection<br/>full history]
  mr --> ds[Dependency Scanning]
  mr --> iac[SAST-IaC<br/>KICS]
  t & sast & sd & ds & iac --> b[build + push<br/>GitLab registry]
  b --> cs[Container Scanning<br/>Trivy]
  cs --> sign["SBOM (Syft) + cosign keyless<br/>id_tokens: SIGSTORE_ID_TOKEN"]
  sign --> dev[deploy dev<br/>environment]
  dev --> dast[DAST API<br/>OpenAPI-driven]
  dast --> prod[deploy production<br/>manual + protected env approvals]
  sast & sd & ds & cs & dast -.-> dash[(Security Dashboard ·<br/>MR security widget)]
```

| Control | GitLab mechanism |
|---|---|
| Block merges on new critical findings | Merge request approval policies (scan result policies) |
| Signing identity | `id_tokens` with `aud: sigstore`; the certificate records project, ref and pipeline |
| Production gate | Protected environment + required approvers + manual job |
| Least-privilege CI credentials | Job tokens scoped per project; OIDC to cloud providers instead of stored keys |

**Validation:** [`.gitlab-ci.yml`](.gitlab-ci.yml) is checked against GitLab's published CI JSON schema in this repo's CI. It can't be executed on GitHub.
