data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
}

# ------------------------------------------------------------------ registry + continuous scanning
resource "aws_ecr_repository" "app" {
  name                 = var.name
  image_tag_mutability = "IMMUTABLE"
  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.pipeline.arn
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({ rules = [{
    rulePriority = 1, description = "expire untagged images after 14 days"
    selection    = { tagStatus = "untagged", countType = "sinceImagePushed", countUnit = "days", countNumber = 14 }
    action       = { type = "expire" }
  }] })
}

# Amazon Inspector enhanced scanning: rescans images as new CVEs are published.
resource "aws_ecr_registry_scanning_configuration" "this" {
  scan_type = "ENHANCED"
  rule {
    scan_frequency = "CONTINUOUS_SCAN"
    repository_filter {
      filter      = var.name
      filter_type = "WILDCARD"
    }
  }
}

# ------------------------------------------------------------------ signing (AWS Signer, Notation format)
resource "aws_signer_signing_profile" "images" {
  platform_id = "Notation-OCI-SHA384-ECDSA"
  name_prefix = "images_"
  signature_validity_period {
    value = 12
    type  = "MONTHS"
  }
}

# ------------------------------------------------------------------ pipeline storage + encryption
resource "aws_kms_key" "pipeline" {
  description         = "CodePipeline artifacts and ECR"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "artifacts" {
  bucket_prefix = "${var.name}-artifacts-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.pipeline.arn
    }
  }
}

# GitHub connection (OAuth app handshake completed once in the console; no stored tokens).
resource "aws_codestarconnections_connection" "github" {
  name          = "github-${substr(var.name, 0, 20)}"
  provider_type = "GitHub"
}

# ------------------------------------------------------------------ CodeBuild: test, build, scan, SBOM, sign
data "aws_iam_policy_document" "codebuild_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["codebuild.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "codebuild" {
  name               = "${var.name}-codebuild"
  assume_role_policy = data.aws_iam_policy_document.codebuild_assume.json
}

resource "aws_iam_role_policy" "codebuild" {
  role = aws_iam_role.codebuild.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
      {
        Effect = "Allow", Resource = aws_ecr_repository.app.arn
        Action = ["ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage", "ecr:DescribeImages"]
      },
      { Effect = "Allow", Action = ["signer:SignPayload", "signer:GetSigningProfile"], Resource = aws_signer_signing_profile.images.arn },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${aws_s3_bucket.artifacts.arn}/*" },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.pipeline.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.codebuild.arn}:*" },
    ]
  })
}

resource "aws_cloudwatch_log_group" "codebuild" {
  name              = "/codebuild/${var.name}"
  retention_in_days = 90
}

resource "aws_codebuild_project" "secure_build" {
  name           = "${var.name}-secure-build"
  service_role   = aws_iam_role.codebuild.arn
  encryption_key = aws_kms_key.pipeline.arn
  build_timeout  = 30
  artifacts { type = "CODEPIPELINE" }
  environment {
    compute_type    = "BUILD_GENERAL1_MEDIUM"
    image           = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
    type            = "LINUX_CONTAINER"
    privileged_mode = true # docker build
    environment_variable {
      name  = "REPO_URI"
      value = aws_ecr_repository.app.repository_url
    }
    environment_variable {
      name  = "SIGNER_PROFILE_ARN"
      value = aws_signer_signing_profile.images.arn
    }
  }
  logs_config {
    cloudwatch_logs { group_name = aws_cloudwatch_log_group.codebuild.name }
  }
  source {
    type      = "CODEPIPELINE"
    buildspec = file("${path.module}/buildspec.yml")
  }
}

# ------------------------------------------------------------------ CodePipeline: source -> secure build -> approval
data "aws_iam_policy_document" "codepipeline_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["codepipeline.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "codepipeline" {
  name               = "${var.name}-codepipeline"
  assume_role_policy = data.aws_iam_policy_document.codepipeline_assume.json
}

resource "aws_iam_role_policy" "codepipeline" {
  role = aws_iam_role.codepipeline.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["codestar-connections:UseConnection"], Resource = aws_codestarconnections_connection.github.arn },
      { Effect = "Allow", Action = ["codebuild:StartBuild", "codebuild:BatchGetBuilds"], Resource = aws_codebuild_project.secure_build.arn },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:GetBucketVersioning"], Resource = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"] },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.pipeline.arn },
      { Effect = "Allow", Action = ["sns:Publish"], Resource = aws_sns_topic.security.arn },
    ]
  })
}

resource "aws_codepipeline" "this" {
  name          = var.name
  role_arn      = aws_iam_role.codepipeline.arn
  pipeline_type = "V2"
  artifact_store {
    type     = "S3"
    location = aws_s3_bucket.artifacts.bucket
    encryption_key {
      id   = aws_kms_key.pipeline.arn
      type = "KMS"
    }
  }
  stage {
    name = "Source"
    action {
      name             = "GitHub"
      category         = "Source"
      owner            = "AWS"
      provider         = "CodeStarSourceConnection"
      version          = "1"
      output_artifacts = ["source"]
      configuration = {
        ConnectionArn    = aws_codestarconnections_connection.github.arn
        FullRepositoryId = var.github_repository
        BranchName       = "main"
      }
    }
  }
  stage {
    name = "SecureBuild"
    action {
      name             = "TestScanBuildSign"
      category         = "Build"
      owner            = "AWS"
      provider         = "CodeBuild"
      version          = "1"
      input_artifacts  = ["source"]
      output_artifacts = ["image"]
      configuration    = { ProjectName = aws_codebuild_project.secure_build.name }
    }
  }
  stage {
    name = "Approve"
    action {
      name     = "SecurityReview"
      category = "Approval"
      owner    = "AWS"
      provider = "Manual"
      version  = "1"
      configuration = {
        NotificationArn = aws_sns_topic.security.arn
        CustomData      = "Review the Inspector findings and SBOM in the build artifacts before promoting."
      }
    }
  }
}

# ------------------------------------------------------------------ continuous monitoring: critical findings -> SNS
resource "aws_sns_topic" "security" {
  name              = "${var.name}-security"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.security_alert_email == null ? 0 : 1
  topic_arn = aws_sns_topic.security.arn
  protocol  = "email"
  endpoint  = var.security_alert_email
}

resource "aws_cloudwatch_event_rule" "critical_findings" {
  name        = "${var.name}-inspector-critical"
  description = "New CRITICAL/HIGH Inspector findings for images in this repository"
  event_pattern = jsonencode({
    source      = ["aws.inspector2"]
    detail-type = ["Inspector2 Finding"]
    detail = {
      severity  = ["CRITICAL", "HIGH"]
      status    = ["ACTIVE"]
      resources = { details = { awsEcrContainerImage = { repositoryName = [var.name] } } }
    }
  })
}

resource "aws_cloudwatch_event_target" "sns" {
  rule = aws_cloudwatch_event_rule.critical_findings.name
  arn  = aws_sns_topic.security.arn
}

resource "aws_sns_topic_policy" "events" {
  arn = aws_sns_topic.security.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sns:Publish", Resource = aws_sns_topic.security.arn
      Principal = { Service = "events.amazonaws.com" }
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.critical_findings.arn } }
    }]
  })
}
