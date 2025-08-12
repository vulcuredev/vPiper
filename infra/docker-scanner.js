const path = require('path');
const SEVERITY = require('../utils/severity');

function scan(content, filePath) {
  const findings = [];
  const lines = content.split('\n');

  lines.forEach((line, index) => {
    const lineno = index + 1;

    // Rule 1: Avoid :latest tag
    if (/FROM\s+\S+:latest/i.test(line)) {
      findings.push({
        filePath: filePath || 'unknown',
        lineno,
        rule: 'Avoid using :latest tag in Dockerfile',
        severity: SEVERITY.MEDIUM,
        code: line.trim(),
      });
    }

    // Rule 2: Avoid root user
    if (/USER\s+root/i.test(line)) {
      findings.push({
        filePath: filePath || 'unknown',
        lineno,
        rule: 'Avoid using root user',
        severity: SEVERITY.HIGH,
        code: line.trim(),
      });
    }

    // Rule 3: Hardcoded ENV secrets
    if (/ENV\s+(PASSWORD|TOKEN|SECRET|KEY)\s*=\s*.+/i.test(line)) {
      findings.push({
        filePath: filePath || 'unknown',
        lineno,
        rule: 'Hardcoded secret in ENV',
        severity: SEVERITY.HIGH,
        code: line.trim(),
      });
    }

    // Rule 4: No cleanup on package install
    if (/RUN\s+(apk|apt)-get\s+install\b/i.test(line) && !line.includes('--no-cache') && !line.includes('rm -rf')) {
      findings.push({
        filePath: filePath || 'unknown',
        lineno,
        rule: 'Package install without cleanup or --no-cache',
        severity: SEVERITY.MEDIUM,
        code: line.trim(),
      });
    }
  });

  return findings;
}

module.exports = { scan };

