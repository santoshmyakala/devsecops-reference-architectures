# 02 · GitLab-native DevSecOps

GitLab ships maintained security analyzers as CI templates, and its findings appear in merge requests and the Security Dashboard. This pipeline combines them with **Sigstore keyless signing using GitLab's own OIDC tokens** and **protected environments**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/flow-dark.svg">
  <img alt="GitLab: a merge request runs unit tests, SAST, Secret Detection, Dependency Scanning and KICS in parallel; then build and push, Container Scanning, SBOM and cosign signing, deploy to dev, DAST API and an approved production deploy; findings go to the security dashboard." src="diagrams/flow-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="diagrams">diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

| Control | GitLab mechanism |
|---|---|
| Block merges on new critical findings | Merge request approval policies (scan result policies) |
| Signing identity | `id_tokens` with `aud: sigstore`; the certificate records project, ref and pipeline |
| Production gate | Protected environment + required approvers + manual job |
| Least-privilege CI credentials | Job tokens scoped per project; OIDC to cloud providers instead of stored keys |

**Validation:** [`.gitlab-ci.yml`](.gitlab-ci.yml) is checked against GitLab's published CI JSON schema in this repo's CI. It can't be executed on GitHub.
