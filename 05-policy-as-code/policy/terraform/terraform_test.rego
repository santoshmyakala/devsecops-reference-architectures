package terraform_test

import data.terraform

plan(rc) := {"resource_changes": [object.union({"mode": "managed", "change": {"actions": ["create"]}}, rc)]}

test_ssh_open_to_world_denied if {
	count(terraform.deny) == 1 with input as plan({"address": "aws_security_group_rule.ssh", "type": "aws_security_group_rule", "change": {"actions": ["create"], "after": {"type": "ingress", "cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22}}})
}

test_port_range_covering_rdp_denied if {
	some msg in terraform.deny with input as plan({"address": "x", "type": "aws_vpc_security_group_ingress_rule", "change": {"actions": ["create"], "after": {"cidr_ipv4": "0.0.0.0/0", "from_port": 3000, "to_port": 4000}}})
	contains(msg, "3389")
}

test_https_open_to_world_allowed if {
	count(terraform.deny) == 0 with input as plan({"address": "x", "type": "aws_security_group_rule", "change": {"actions": ["create"], "after": {"type": "ingress", "cidr_blocks": ["0.0.0.0/0"], "from_port": 443, "to_port": 443}}})
}

test_partial_public_access_block_denied if {
	count(terraform.deny) == 2 with input as plan({"address": "b", "type": "aws_s3_bucket_public_access_block", "change": {"actions": ["create"], "after": {"block_public_acls": true, "block_public_policy": false, "ignore_public_acls": true, "restrict_public_buckets": false}}})
}

test_unencrypted_rds_denied if {
	count(terraform.deny) == 1 with input as plan({"address": "db", "type": "aws_db_instance", "change": {"actions": ["create"], "after": {"storage_encrypted": false}}})
}

test_azure_storage_weak_tls_and_public_blobs_denied if {
	count(terraform.deny) == 2 with input as plan({"address": "st", "type": "azurerm_storage_account", "change": {"actions": ["create"], "after": {"min_tls_version": "TLS1_0", "allow_nested_items_to_be_public": true}}})
}

test_deletes_are_ignored if {
	count(terraform.deny) == 0 with input as plan({"address": "db", "type": "aws_db_instance", "change": {"actions": ["delete"], "after": null}})
}

test_missing_owner_tag_warns if {
	count(terraform.warn) == 1 with input as plan({"address": "q", "type": "aws_sqs_queue", "change": {"actions": ["create"], "after": {"tags_all": {"env": "dev"}}}})
}
