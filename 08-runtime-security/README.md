# 08 · Runtime threat detection (Falco)

Build-time controls can't see what happens **after** a container starts. Falco watches syscalls (eBPF) and alerts on behaviour that should never happen in this workload.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/flow-dark.svg">
  <img alt="Runtime security: Falco's eBPF probe watches pod syscalls on each node, evaluates rules and sends alerts to Falcosidekick, which fans out to Slack or Teams, a SIEM and optionally Falco Talon for automated response." src="diagrams/flow-light.svg" width="100%">
</picture>

<sub>Animated diagram generated from <a href="diagrams">diagrams/*.yaml</a> with <a href="https://github.com/santoshmyakala/santoshmyakala/tree/main/tools/archdiagram">archdiagram</a>.</sub>

| Rule | Why it matters for this workload | MITRE |
|---|---|---|
| Shell spawned in container | The image never needs a shell | T1059 |
| Write below `/etc` | The root filesystem is read-only by design | T1543 |
| Package manager at runtime | Bypasses image scanning and signing | Persistence |
| Outbound connection from the model API | The API only receives traffic | T1041 |

**Validation:** `falco -V` against Falco's default ruleset plus [`falco-rules.yaml`](falco-rules.yaml) passes, and runs in CI. The validator caught two mistakes while writing these rules:
- CIDR matching needs `fd.snet`, not `fd.sip`;
- label keys containing `/` need bracket syntax.

Managed equivalents: **GuardDuty EKS Runtime Monitoring** (AWS) and **Defender for Containers** (Azure).
