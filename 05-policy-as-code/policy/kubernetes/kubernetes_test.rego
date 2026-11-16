package kubernetes_test

import data.kubernetes

deployment(container, pod_sc) := {
	"kind": "Deployment", "metadata": {"name": "app"},
	"spec": {"template": {"spec": {"securityContext": pod_sc, "containers": [container]}}},
}

good := {
	"name": "api", "image": "ghcr.io/x/api@sha256:abc",
	"securityContext": {"allowPrivilegeEscalation": false},
	"resources": {"limits": {"memory": "256Mi"}},
}

test_compliant_deployment if {
	count(kubernetes.deny) == 0 with input as deployment(good, {"runAsNonRoot": true})
	count(kubernetes.warn) == 0 with input as deployment(good, {"runAsNonRoot": true})
}

test_container_level_non_root_is_enough if {
	c := object.union(good, {"securityContext": {"allowPrivilegeEscalation": false, "runAsNonRoot": true}})
	count(kubernetes.deny) == 0 with input as deployment(c, {})
}

test_root_denied if {
	count(kubernetes.deny) == 1 with input as deployment(good, {})
}

test_privileged_latest_denied if {
	c := object.union(good, {"image": "nginx:latest", "securityContext": {"privileged": true, "allowPrivilegeEscalation": false}})
	count(kubernetes.deny) == 2 with input as deployment(c, {"runAsNonRoot": true})
}

test_untagged_image_denied if {
	c := object.union(good, {"image": "nginx"})
	count(kubernetes.deny) == 1 with input as deployment(c, {"runAsNonRoot": true})
}

test_registry_port_is_not_a_tag if {
	c := object.union(good, {"image": "registry.local:5000/team/api"})
	count(kubernetes.deny) == 1 with input as deployment(c, {"runAsNonRoot": true})
}

test_host_path_and_network_denied if {
	d := deployment(good, {"runAsNonRoot": true})
	p := object.union(d, {"spec": {"template": {"spec": {"hostNetwork": true, "volumes": [{"name": "docker", "hostPath": {"path": "/var/run/docker.sock"}}]}}}})
	count(kubernetes.deny) == 2 with input as p
}
