const SEVERITY = require('../utils/severity');

function scan(content, filePath) {
  const findings = [];

  // Rule 1: Hardcoded AWS credentials
  if (/aws_access_key_id|aws_secret_access_key/i.test(content)) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'Hardcoded AWS credentials',
      recommendation: 'Use environment variables or secret manager',
      file: filePath,
      line: 1,
    });
  }

  // Rule 2: Public security group
  if (/0\.0\.0\.0\/0/.test(content)) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'Public security group rule detected',
      recommendation: 'Restrict IP ranges in security groups',
      file: filePath,
      line: 1,
    });
  }

  // Rule 3: S3 bucket without encryption
  if (/resource\s+"aws_s3_bucket"\s+".*?"[\s\S]*?(?<!server_side_encryption_configuration)/.test(content)) {
    findings.push({
      severity: SEVERITY.MEDIUM,
      issue: 'S3 bucket missing encryption',
      recommendation: 'Add server_side_encryption_configuration block',
      file: filePath,
      line: 1,
    });
  }

  // Rule 4: S3 bucket without versioning
  if (/resource\s+"aws_s3_bucket"\s+".*?"[\s\S]*?(?<!versioning\s+\{)/.test(content)) {
    findings.push({
      severity: SEVERITY.MEDIUM,
      issue: 'S3 bucket missing versioning',
      recommendation: 'Enable versioning on S3 buckets',
      file: filePath,
      line: 1,
    });
  }

  // Rule 5: IAM policy with Action "*"
  if (/action\s+=\s+\["?\*"?\]/i.test(content)) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'Overly permissive IAM policy (Action = "*")',
      recommendation: 'Restrict to specific actions only',
      file: filePath,
      line: 1,
    });
  }

  // Rule 6: IAM policy with Resource "*"
  if (/resource\s+=\s+\["?\*"?\]/i.test(content)) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'Overly permissive IAM policy (Resource = "*")',
      recommendation: 'Restrict to specific resources',
      file: filePath,
      line: 1,
    });
  }

  // Rule 7: RDS instance without encryption
  if (/resource\s+"aws_db_instance"\s+".*?"[\s\S]*?storage_encrypted\s+=\s+false/.test(content)) {
    findings.push({
      severity: SEVERITY.MEDIUM,
      issue: 'RDS instance storage encryption is disabled',
      recommendation: 'Enable storage_encrypted = true',
      file: filePath,
      line: 1,
    });
  }

  // Rule 8: Publicly accessible RDS
  if (/resource\s+"aws_db_instance"\s+".*?"[\s\S]*?publicly_accessible\s+=\s+true/.test(content)) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'RDS instance is publicly accessible',
      recommendation: 'Set publicly_accessible = false',
      file: filePath,
      line: 1,
    });
  }

// Rule 9: EKS without encryption
if (/resource\s+"aws_eks_cluster"[\s\S]*?encryption_config\s+=\s+\[\]/.test(content) || /resource\s+"aws_eks_cluster"[\s\S]*?(?<!encryption_config)/.test(content)) {
  findings.push({
    severity: SEVERITY.MEDIUM,
    issue: 'EKS cluster without secrets encryption',
    recommendation: 'Use encryption_config to enable secrets encryption',
    file: filePath,
    line: 1,
  });
}

// Rule 10: EC2 instance with public IP
if (/resource\s+"aws_instance"[\s\S]*?associate_public_ip_address\s+=\s+true/.test(content)) {
  findings.push({
    severity: SEVERITY.HIGH,
    issue: 'EC2 instance has public IP address enabled',
    recommendation: 'Avoid assigning public IP unless absolutely necessary',
    file: filePath,
    line: 1,
  });
}

// Rule 11: Lambda with overly permissive permissions
if (/resource\s+"aws_lambda_permission"[\s\S]*?(action\s+=\s+"?\*"?|principal\s+=\s+"?\*"?)/i.test(content)) {
  findings.push({
    severity: SEVERITY.HIGH,
    issue: 'Lambda permission allows wildcard Action or Principal',
    recommendation: 'Restrict Action and Principal in Lambda permissions',
    file: filePath,
    line: 1,
  });
}

  return findings;
}

module.exports = { scan };

