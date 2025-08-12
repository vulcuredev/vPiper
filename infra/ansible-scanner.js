const SEVERITY = require('../utils/severity');

function scan(content, filePath) {
  const findings = [];

  const lines = content.split('\n');

  lines.forEach((line, idx) => {
    const lineNum = idx + 1;

    // 1. Insecure shell/command usage
    if (/^\s*-\s*(shell|command):/.test(line) && !/creates:|removes:/.test(content)) {
      findings.push({
        severity: 'Medium',
        issue: 'Ansible shell/command used without "creates"/"removes"',
        recommendation: 'Add "creates" or "removes" to make the task idempotent',
        file: filePath,
        line: lineNum
      });
    }

    // 2. Hardcoded passwords
    if (/password\s*:\s*["']?(admin|root|123|password)["']?/i.test(line)) {
      findings.push({
        severity: 'High',
        issue: 'Hardcoded weak password detected',
        recommendation: 'Avoid hardcoding passwords, use Ansible Vault or vars files with proper permissions',
        file: filePath,
        line: lineNum
      });
    }

    // 3. Use of plain text secrets or tokens
    if (/api[_-]?key\s*:\s*["']?[A-Za-z0-9_\-]{10,}["']?/i.test(line) || /token\s*:\s*["']?[A-Za-z0-9]{10,}["']?/i.test(line)) {
      findings.push({
        severity: 'High',
        issue: 'API key or token in plain text',
        recommendation: 'Store keys securely using Ansible Vault',
        file: filePath,
        line: lineNum
      });
    }

    // 4. sudo usage without `become`
    if (/sudo/.test(line) && !/become: true/.test(content)) {
      findings.push({
        severity: 'Medium',
        issue: 'Use of sudo without Ansible "become"',
        recommendation: 'Use "become: true" for privilege escalation instead of sudo',
        file: filePath,
        line: lineNum
      });
    }

    // 5. Unencrypted Vault file detection
    if (/^(\$ANSIBLE_VAULT;|ANSIBLE_VAULT)/.test(line)) {
      // This is actually good; we skip it.
    } else if (filePath.includes('vault') && /password|key|token/i.test(line)) {
      findings.push({
        severity: 'High',
        issue: 'Vault file contains secrets in plain text',
        recommendation: 'Encrypt the file using `ansible-vault encrypt`',
        file: filePath,
        line: lineNum
      });
    }

    // 6. Use of deprecated modules
    if (/sudo:/.test(line)) {
      findings.push({
        severity: 'Low',
        issue: 'Deprecated "sudo" directive used',
        recommendation: 'Use "become" instead of "sudo"',
        file: filePath,
        line: lineNum
      });
    }

    // 7. World-writable file or directory permissions
    if (/mode:\s*["']?0?77[7-9]["']?/.test(line)) {
      findings.push({
        severity: 'High',
        issue: 'File/Directory has world-writable permissions (0777)',
        recommendation: 'Avoid using 0777 mode, apply least privilege principle',
        file: filePath,
        line: lineNum
      });
    }

    // 8. Use of `with_items` without `loop_control`
    if (/with_items:/.test(line) && !/loop_control:/.test(content)) {
      findings.push({
        severity: 'Low',
        issue: 'with_items used without loop_control',
        recommendation: 'Use loop_control with label to improve task readability and debug output',
        file: filePath,
        line: lineNum
      });
    }

    // 9. Use of plain "copy" with password in content
    if (/copy:/.test(line) && /content:\s*.*(password|key)/i.test(content)) {
      findings.push({
        severity: 'High',
        issue: 'Sensitive content in plain copy module',
        recommendation: 'Use Ansible Vault or template + vars instead of hardcoded values in copy',
        file: filePath,
        line: lineNum
      });
    }
  });

  return findings;
}

module.exports = { scan };

