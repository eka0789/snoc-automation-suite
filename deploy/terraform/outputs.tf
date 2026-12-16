output "audit_bucket_name" {
  value = aws_s3_bucket.snoc_audit_archive.bucket
}

output "rds_endpoint" {
  value = aws_db_instance.snoc_postgres.endpoint
}

output "sns_escalation_topic_arn" {
  value = aws_sns_topic.snoc_p1_escalation.arn
}
