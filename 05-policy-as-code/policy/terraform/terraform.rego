# Guardrails evaluated against `terraform show -json <plan>` before apply.
package terraform

changes contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_security_group_rule"
	rc.change.after.type == "ingress"
	"0.0.0.0/0" in rc.change.after.cidr_blocks
	some port in {22, 3389}
	rc.change.after.from_port <= port
	rc.change.after.to_port >= port
	msg := sprintf("%s opens admin port %d to the internet", [rc.address, port])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.change.after.cidr_ipv4 == "0.0.0.0/0"
	some port in {22, 3389}
	rc.change.after.from_port <= port
	rc.change.after.to_port >= port
	msg := sprintf("%s opens admin port %d to the internet", [rc.address, port])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_s3_bucket_public_access_block"
	some setting in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	rc.change.after[setting] != true
	msg := sprintf("%s must set %s = true", [rc.address, setting])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_db_instance"
	rc.change.after.storage_encrypted != true
	msg := sprintf("%s must enable storage encryption", [rc.address])
}

deny contains msg if {
	some rc in changes
	rc.type == "azurerm_storage_account"
	rc.change.after.min_tls_version != "TLS1_2"
	msg := sprintf("%s must require TLS 1.2", [rc.address])
}

deny contains msg if {
	some rc in changes
	rc.type == "azurerm_storage_account"
	rc.change.after.allow_nested_items_to_be_public == true
	msg := sprintf("%s must not allow anonymous blob access", [rc.address])
}

warn contains msg if {
	some rc in changes
	startswith(rc.type, "aws_")
	tags := object.get(rc.change.after, "tags_all", object.get(rc.change.after, "tags", {}))
	is_object(tags)
	not tags.owner
	rc.mode == "managed"
	msg := sprintf("%s has no 'owner' tag", [rc.address])
}
