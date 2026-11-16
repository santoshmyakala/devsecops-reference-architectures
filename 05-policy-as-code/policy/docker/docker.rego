# Dockerfile rules (conftest parses Dockerfiles into [{Cmd, Value, Stage, ...}]).
package docker

from_images contains img if {
	some instr in input
	instr.Cmd == "from"
	img := instr.Value[0]
}

deny contains msg if {
	some img in from_images
	endswith(img, ":latest")
	msg := sprintf("base image %q uses :latest", [img])
}

deny contains msg if {
	some img in from_images
	not contains(img, ":")
	not contains(img, "@")
	lower(img) != "scratch"
	msg := sprintf("base image %q is not pinned to a tag or digest", [img])
}

# The final stage must switch to a non-root user.
final_stage := max({instr.Stage | some instr in input})

deny contains "the final stage never sets USER (container would run as root)" if {
	count([instr | some instr in input; instr.Stage == final_stage; instr.Cmd == "user"]) == 0
}

deny contains msg if {
	some instr in input
	instr.Stage == final_stage
	instr.Cmd == "user"
	instr.Value[0] in {"root", "0", "0:0"}
	msg := "the final stage runs as root"
}

deny contains msg if {
	some instr in input
	instr.Cmd == "add"
	some src in array.slice(instr.Value, 0, count(instr.Value) - 1)
	regex.match(`^https?://`, src)
	msg := sprintf("ADD %q fetches remote content; use curl + checksum or COPY", [src])
}

deny contains msg if {
	some instr in input
	instr.Cmd in {"env", "arg"}
	some v in instr.Value
	regex.match(`(?i)(password|secret|token|api_?key)`, v)
	msg := sprintf("%s %q looks like a secret baked into the image", [upper(instr.Cmd), v])
}
