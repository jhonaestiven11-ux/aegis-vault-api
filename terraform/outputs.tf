output "instance_id" {
  description = "EC2 Instance ID"
  value       = aws_instance.aegis_ec2.id
}

output "public_ip" {
  description = "Public IP address of the EC2 instance"
  value       = aws_instance.aegis_ec2.public_ip
}

output "security_group_id" {
  description = "Security Group ID attached to the instance"
  value       = aws_security_group.aegis_api_sg.id
}