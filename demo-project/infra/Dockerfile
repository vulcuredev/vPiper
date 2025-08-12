if (/FROM\s+\S+:latest/i.test(line)) {
  findings.push({
    filePath: filePath || 'unknown',
    lineno: lineno || -1,
    rule: 'Avoid using :latest tag in Dockerfile',
    severity: SEVERITY.MEDIUM,
    code: line ? line.trim() : 'N/A',
  });
}

