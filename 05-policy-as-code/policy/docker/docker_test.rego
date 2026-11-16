package docker_test

import data.docker

i(stage, cmd, value) := {"Stage": stage, "Cmd": cmd, "Value": value}

test_good_multistage if {
	count(docker.deny) == 0 with input as [
		i(0, "from", ["python:3.12-slim", "AS", "build"]),
		i(1, "from", ["python:3.12-slim"]),
		i(1, "user", ["10001"]),
	]
}

test_latest_unpinned_and_root_denied if {
	count(docker.deny) == 3 with input as [
		i(0, "from", ["alpine:latest"]),
		i(1, "from", ["ubuntu"]),
		i(1, "run", ["apt-get update"]),
	]
}

test_user_only_in_builder_stage_denied if {
	count(docker.deny) == 1 with input as [
		i(0, "from", ["golang:1.24"]),
		i(0, "user", ["builder"]),
		i(1, "from", ["gcr.io/distroless/static:nonroot"]),
	]
}

test_remote_add_and_secret_env_denied if {
	count(docker.deny) == 2 with input as [
		i(0, "from", ["python:3.12-slim"]),
		i(0, "add", ["https://example.com/tool.tgz", "/opt/"]),
		i(0, "env", ["DB_PASSWORD", "hunter2"]),
		i(0, "user", ["app"]),
	]
}
