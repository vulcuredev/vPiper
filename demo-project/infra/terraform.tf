# Hardcoded credentials (Bad practice)
provider "aws" {
  access_key = "AKIA1234567890"
  secret_key = "abc123SECRET"
  region     = "us-east-1"
}

# Public Security Group
resource "aws_security_group" "public_sg" {
  name        = "public_sg"
  description = "Allow all inbound traffic"
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# S3 bucket without encryption or versioning
resource "aws_s3_bucket" "unsecure_bucket" {
  bucket = "vulnerable-bucket"
}

# IAM policy with Action and Resource as "*"
resource "aws_iam_policy" "dangerous_policy" {
  name   = "dangerous_policy"
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Action   = "*",
      Resource = "*",
      Effect   = "Allow"
    }]
  })
}

# RDS without encryption and publicly accessible
resource "aws_db_instance" "rds_instance" {
  allocated_storage    = 20
  engine               = "mysql"
  instance_class       = "db.t2.micro"
  name                 = "vulndb"
  username             = "admin"
  password             = "password"
  publicly_accessible  = true
  storage_encrypted    = false
}

# EKS cluster without encryption
resource "aws_eks_cluster" "bad_eks" {
  name     = "bad-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks-role"

  vpc_config {
    subnet_ids = ["subnet-abc123"]
  }
}

# EC2 with public IP
resource "aws_instance" "public_ec2" {
  ami           = "ami-12345678"
  instance_type = "t2.micro"
  associate_public_ip_address = true
}

# Lambda with wildcard policy
resource "aws_lambda_permission" "wild_lambda" {
  statement_id  = "AllowExecutionFromAnywhere"
  action        = "*"
  principal     = "*"
  function_name = "bad-lambda"
}

