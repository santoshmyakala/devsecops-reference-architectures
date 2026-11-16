mock_provider "aws" {
  override_during = plan
  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }
  override_data {
    target = data.aws_iam_policy_document.codebuild_assume
    values = { json = "{}" }
  }
  override_data {
    target = data.aws_iam_policy_document.codepipeline_assume
    values = { json = "{}" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:eu-north-1:111111111111:key/11111111-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_ecr_repository" {
    defaults = { arn = "arn:aws:ecr:eu-north-1:111111111111:repository/wine-quality-api", repository_url = "111111111111.dkr.ecr.eu-north-1.amazonaws.com/wine-quality-api" }
  }
  mock_resource "aws_signer_signing_profile" {
    defaults = { arn = "arn:aws:signer:eu-north-1:111111111111:/signing-profiles/images_abc" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::wine-quality-api-artifacts-abc", bucket = "wine-quality-api-artifacts-abc" }
  }
  mock_resource "aws_codestarconnections_connection" {
    defaults = { arn = "arn:aws:codeconnections:eu-north-1:111111111111:connection/abc" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111111111111:role/pipeline" }
  }
  mock_resource "aws_codebuild_project" {
    defaults = { arn = "arn:aws:codebuild:eu-north-1:111111111111:project/wine-quality-api-secure-build" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:eu-north-1:111111111111:log-group:/codebuild/wine-quality-api" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:eu-north-1:111111111111:wine-quality-api-security" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:eu-north-1:111111111111:rule/wine-quality-api-inspector-critical" }
  }
}

run "supply_chain_controls" {
  command = plan

  assert {
    condition     = aws_ecr_repository.app.image_tag_mutability == "IMMUTABLE"
    error_message = "Tags must be immutable so a signed tag cannot be re-pointed."
  }
  assert {
    condition     = aws_ecr_registry_scanning_configuration.this.scan_type == "ENHANCED"
    error_message = "Inspector enhanced (continuous) scanning required."
  }
  assert {
    condition     = aws_signer_signing_profile.images.platform_id == "Notation-OCI-SHA384-ECDSA"
    error_message = "Images are signed with AWS Signer in Notation format."
  }
  assert {
    condition     = [for s in aws_codepipeline.this.stage : s.name] == ["Source", "SecureBuild", "Approve"]
    error_message = "Pipeline stages: source, secure build, manual security approval."
  }
}

run "least_privilege_and_encryption" {
  command = plan

  assert {
    condition     = alltrue([for s in jsondecode(aws_iam_role_policy.codebuild.policy).Statement : s.Resource == "*" ? s.Action == ["ecr:GetAuthorizationToken"] : true])
    error_message = "Only ecr:GetAuthorizationToken may use Resource '*' (it has no resource-level permissions)."
  }
  assert {
    condition     = alltrue([for s in aws_codepipeline.this.artifact_store : s.encryption_key[0].type == "KMS"])
    error_message = "Pipeline artifacts encrypted with the customer-managed key."
  }
  assert {
    condition     = jsondecode(aws_sns_topic_policy.events.policy).Statement[0].Condition.ArnEquals["aws:SourceArn"] == aws_cloudwatch_event_rule.critical_findings.arn
    error_message = "Only the findings rule may publish to the security topic."
  }
  assert {
    condition     = contains(jsondecode(aws_cloudwatch_event_rule.critical_findings.event_pattern).detail.severity, "CRITICAL")
    error_message = "Critical findings must alert."
  }
}
