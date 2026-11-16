# Pod-security rules for Kubernetes manifests (Deployments, StatefulSets, DaemonSets, Jobs, Pods).
package kubernetes

workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "Job"}

pod_spec := input.spec.template.spec if input.kind in workload_kinds

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

containers contains c if {
	some c in pod_spec.containers
}

containers contains c if {
	some c in pod_spec.initContainers
}

name := sprintf("%s/%s", [input.kind, input.metadata.name])

deny contains msg if {
	some c in containers
	c.securityContext.privileged == true
	msg := sprintf("%s: container %q is privileged", [name, c.name])
}

deny contains msg if {
	some c in containers
	not object.get(c, ["securityContext", "runAsNonRoot"], object.get(pod_spec, ["securityContext", "runAsNonRoot"], false))
	msg := sprintf("%s: container %q may run as root (set runAsNonRoot)", [name, c.name])
}

deny contains msg if {
	some c in containers
	object.get(c, ["securityContext", "allowPrivilegeEscalation"], true) != false
	msg := sprintf("%s: container %q must set allowPrivilegeEscalation=false", [name, c.name])
}

deny contains msg if {
	some c in containers
	not contains(c.image, "@")
	not regex.match(`:[^/]+$`, c.image)
	msg := sprintf("%s: container %q image %q has no tag or digest", [name, c.name, c.image])
}

deny contains msg if {
	some c in containers
	endswith(c.image, ":latest")
	msg := sprintf("%s: container %q uses the mutable :latest tag", [name, c.name])
}

deny contains msg if {
	some v in pod_spec.volumes
	v.hostPath
	msg := sprintf("%s: hostPath volume %q is not allowed", [name, v.name])
}

deny contains msg if {
	pod_spec.hostNetwork == true
	msg := sprintf("%s: hostNetwork is not allowed", [name])
}

warn contains msg if {
	some c in containers
	not c.resources.limits.memory
	msg := sprintf("%s: container %q has no memory limit", [name, c.name])
}
