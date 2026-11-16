variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "name" {
  type    = string
  default = "wine-quality-api"
}

variable "github_repository" {
  description = "owner/repo built by the pipeline."
  type        = string
  default     = "santoshmyakala/wine-quality-mlops"
}

variable "security_alert_email" {
  type    = string
  default = null
}
