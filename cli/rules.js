
function runRules(parsed, filePath) {
  const findings = [];

  if (!parsed || parsed.error) {
    findings.push({
      severity: 'High',
      issue: parsed.error || 'Invalid pipeline file',
      recommendation: 'Ensure the file is correctly formatted.',
      file: filePath,
      line: 1,
    });
    return findings;
  }

  const rawContent = JSON.stringify(parsed);

  if (rawContent.match(/(token|key|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}/i)) {
    findings.push({
      severity: 'High',
      issue: 'Possible hardcoded secret detected',
      recommendation: 'Use environment variables or secret managers.',
      file: filePath,
      line: 1,
    });
  }

  if (rawContent.includes('curl') && !rawContent.includes('sha256')) {
    findings.push({
      severity: 'Medium',
      issue: 'curl used without checksum verification',
      recommendation: 'Validate downloads with SHA256 checksum.',
      file: filePath,
      line: 1,
    });
  }

  if (rawContent.includes('latest')) {
    findings.push({
      severity: 'Low',
      issue: 'Use of "latest" tag in image or tool',
      recommendation: 'Pin to specific version for reliability.',
      file: filePath,
      line: 1,
    });
  }

  return findings;
}

module.exports = { runRules };
