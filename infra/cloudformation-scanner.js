const SEVERITY = require('../utils/severity');
const yaml = require('js-yaml');

function scan(content, filePath) {
  const findings = [];

  let parsed;
  try {
    parsed = yaml.load(content);
  } catch (e) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'YAML parse error',
      recommendation: 'Check file formatting',
      file: filePath,
      line: 1,
    });
    return findings;
  }

  const raw = JSON.stringify(parsed);

  // Rule 1: Open CIDR (0.0.0.0/0)
  if (raw.includes('0.0.0.0/0')) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'Open CIDR range detected',
      recommendation: 'Restrict access to specific IPs',
      file: filePath,
      line: 1,
    });
  }

  // Rule 2: Overly permissive IAM policy (Action: "*")
  if (raw.includes('"Action":"*"') || raw.includes('"Action": "*"')) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'Overly permissive IAM Action detected',
      recommendation: 'Use only required actions instead of "*"',
      file: filePath,
      line: 1,
    });
  }

  // Rule 3: Wildcard Resource permissions
  if (raw.includes('"Resource":"*"') || raw.includes('"Resource": "*"')) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'IAM Resource set to "*"',
      recommendation: 'Restrict to specific resources',
      file: filePath,
      line: 1,
    });
  }

  // Rule 4: No encryption on S3 buckets
  if (raw.includes('"AWS::S3::Bucket"') && !raw.includes('BucketEncryption')) {
    findings.push({
      severity: SEVERITY.MEDIUM,
      issue: 'S3 bucket missing encryption settings',
      recommendation: 'Enable BucketEncryption for S3 buckets',
      file: filePath,
      line: 1,
    });
  }

  // Rule 5: No versioning on S3 buckets
  if (raw.includes('"AWS::S3::Bucket"') && !raw.includes('VersioningConfiguration')) {
    findings.push({
      severity: SEVERITY.LOW,
      issue: 'S3 bucket missing versioning',
      recommendation: 'Enable versioning to protect against overwrites/deletions',
      file: filePath,
      line: 1,
    });
  }

  // Rule 6: Security groups allow all traffic
  if (raw.includes('"CidrIp":"0.0.0.0/0"') && (raw.includes('"IpProtocol":"-1"') || raw.includes('"IpProtocol": "-1"'))) {
    findings.push({
      severity: SEVERITY.HIGH,
      issue: 'Security Group allows all traffic',
      recommendation: 'Avoid using "-1" for IpProtocol with open CIDR',
      file: filePath,
      line: 1,
    });
  }

  // Rule 7: No logging for AWS::ApiGateway::Stage
  if (raw.includes('"AWS::ApiGateway::Stage"') && !raw.includes('AccessLogSetting')) {
    findings.push({
      severity: SEVERITY.MEDIUM,
      issue: 'API Gateway stage missing logging configuration',
      recommendation: 'Enable AccessLogSetting for observability',
      file: filePath,
      line: 1,
    });
  }

  // Rule 8: No deletion protection on RDS instances
  if (raw.includes('"AWS::RDS::DBInstance"') && !raw.includes('DeletionProtection')) {
    findings.push({
      severity: SEVERITY.MEDIUM,
      issue: 'RDS instance missing deletion protection',
      recommendation: 'Enable DeletionProtection to prevent accidental data loss',
      file: filePath,
      line: 1,
    });
  }

  return findings;
}

module.exports = { scan };

