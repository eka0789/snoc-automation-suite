variable "aws_region" {
  type        = string
  description = "Region deployment untuk infrastruktur SNOC-Flow"
  default     = "ap-southeast-3" # Jakarta Region
}

variable "environment" {
  type    = string
  default = "production"
}

variable "vpc_id" {
  type        = string
  description = "VPC ID korporat"
}

variable "private_subnet_ids" {
  type        = list(string)
  description = "Daftar Private Subnet ID untuk RDS & SNOC App"
}

variable "db_master_password" {
  type      = string
  sensitive = true
}
