# Baseline Infrastructure-as-Code (IaC) SNOC-Flow — Encrypted Audit S3, RDS Postgres 16, Least-Privilege SG & SNS
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

resource "aws_kms_key" "snoc_kms" {
  description             = "KMS Key untuk enkripsi arsip audit & database SNOC-Flow"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_s3_bucket" "snoc_audit_archive" {
  bucket = "tcid-snoc-audit-archive-${var.environment}"
}

resource "aws_s3_bucket_public_access_block" "snoc_audit_block" {
  bucket                  = aws_s3_bucket.snoc_audit_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "snoc_audit_versioning" {
  bucket = aws_s3_bucket.snoc_audit_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "snoc_audit_sse" {
  bucket = aws_s3_bucket.snoc_audit_archive.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.snoc_kms.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_security_group" "snoc_app_sg" {
  name        = "snoc-flow-app-${var.environment}-sg"
  description = "Least-privilege SG untuk SNOC-Flow API (tanpa SSH/DB publik)"
  vpc_id      = var.vpc_id

  egress {
    description = "Outbound HTTPS untuk ChatOps, GLPI, & Threat Intel"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "snoc_db_sg" {
  name        = "snoc-flow-db-${var.environment}-sg"
  description = "Hanya menerima koneksi PostgreSQL dari Security Group SNOC App"
  vpc_id      = var.vpc_id

  ingress {
    description     = "PostgreSQL dari App SG"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.snoc_app_sg.id]
  }
}

resource "aws_db_subnet_group" "snoc_db_subnets" {
  name       = "snoc-db-subnets-${var.environment}"
  subnet_ids = var.private_subnet_ids
}

resource "aws_db_instance" "snoc_postgres" {
  identifier                  = "snoc-flow-pg-${var.environment}"
  engine                      = "postgres"
  engine_version              = "16.3"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 50
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.snoc_kms.arn
  db_name                     = "snoc_prod"
  username                    = "snoc_admin"
  password                    = var.db_master_password
  db_subnet_group_name        = aws_db_subnet_group.snoc_db_subnets.name
  vpc_security_group_ids      = [aws_security_group.snoc_db_sg.id]
  publicly_accessible         = false
  multi_az                    = true
  backup_retention_period     = 14
  deletion_protection         = true
  skip_final_snapshot         = false
  final_snapshot_identifier   = "snoc-flow-final-${var.environment}"
}

resource "aws_sns_topic" "snoc_p1_escalation" {
  name              = "snoc-p1-escalation-${var.environment}"
  kms_master_key_id = aws_kms_key.snoc_kms.id
}
