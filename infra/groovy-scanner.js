const SEVERITY = require('../utils/severity');


function scan(content, filePath) {
  const findings = [];
  const lines = content.split('\n');

  lines.forEach((line, index) => {
    const lineno = index + 1;

    // Rule 1: Hardcoded secrets (password, token, etc.)
    if (/["']?(password|secret|token|apikey)["']?\s*[:=]\s*["'].*["']/i.test(line)) {
      findings.push({
        severity: SEVERITY.HIGH,
        issue: 'Hardcoded secret detected',
        recommendation: 'Use credentials from a secure store or secrets manager',
        file: filePath,
        line: lineno
      });
    }

    // Rule 2: Use of credentialsId without variable masking
    if (/credentialsId\s*:\s*["'].*["']/.test(line)) {
      findings.push({
        severity: SEVERITY.MEDIUM,
        issue: 'Credentials used without proper masking',
        recommendation: 'Ensure credentials are used in a secure block with masking enabled',
        file: filePath,
        line: lineno
      });
    }

    // Rule 3: Unsafe use of 'sh' or 'bat' without returnStdout
    if (/\b(sh|bat)\s+["'].*["']/.test(line) && !line.includes('returnStdout')) {
      findings.push({
        severity: SEVERITY.MEDIUM,
        issue: `Use of '${RegExp.$1}' without returnStdout`,
        recommendation: 'Use returnStdout: true to prevent leaking output to console',
        file: filePath,
        line: lineno
      });
    }

    // Rule 4: Unsafe use of 'eval'
    if (/\beval\s*\(/.test(line)) {
      findings.push({
        severity: SEVERITY.HIGH,
        issue: 'Use of eval() is dangerous',
        recommendation: 'Avoid using eval(); it can lead to code injection vulnerabilities',
        file: filePath,
        line: lineno
      });
    }

    // Rule 5: Downloading external scripts
    if (/curl\s+.*https?:\/\//.test(line) || /wget\s+.*https?:\/\//.test(line)) {
      findings.push({
        severity: SEVERITY.HIGH,
        issue: 'Use of curl/wget to fetch external scripts',
        recommendation: 'Avoid dynamically downloading scripts; use pre-validated artifacts',
        file: filePath,
        line: lineno
      });
    }

    // Rule 6: Use of input or user prompt
    if (/input\s*\(/.test(line)) {
      findings.push({
        severity: SEVERITY.LOW,
        issue: 'Use of input() prompt in pipeline',
        recommendation: 'Avoid user prompts in automated CI/CD pipelines',
        file: filePath,
        line: lineno
      });
    }

    // Rule 7: Use of 'echo' with secrets (possible secrets leakage)
    if (/echo\s+["'].*(password|token|secret|apikey).*/i.test(line)) {
      findings.push({
        severity: SEVERITY.HIGH,
        issue: 'Echo command may expose secrets in logs',
        recommendation: 'Do not echo sensitive values; mask them or use credentials binding',
        file: filePath,
        line: lineno
      });
    }
  });

  return findings;
}

module.exports = { scan };

