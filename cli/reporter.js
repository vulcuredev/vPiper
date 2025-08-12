
const fs = require('fs');
const path = require('path');

function generate(findings, filePath) {
  const html = `
<!DOCTYPE html>
<html>
<head>
  <title>Super Piper Report</title>
<style>
  body {
    font-family: Arial, sans-serif;
    background: #f9f9f9;
    padding: 20px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 20px;
  }

  th, td {
    padding: 8px 12px;
    border: 1px solid #ccc;
    text-align: left;
  }

  th {
    background: #333;
    color: white;
  }

  tr:nth-child(even) {
    background: #f2f2f2;
  }

  /* Severity colors */
  .high {
    color: red;
    font-weight: bold;
  }

  .medium {
    color: orange;
  }

  .low {
    color: green;
  }

  .severity-ERROR {
    color: #000;
    background-color: #ffcccc;
    font-weight: bold;
  }
</style>
</head>
<body>
  <h1>Super Piper Scan Report</h1>
  <p>Scanned File: <strong>${filePath}</strong></p>
  <table>
    <tr>
      <th>Severity</th><th>Issue</th><th>Recommendation</th><th>File</th><th>Line</th>
    </tr>
    ${findings.map(f => `
    <tr>
      <td class="${f.severity.toLowerCase()}">${f.severity}</td>
      <td>${f.issue}</td>
      <td>${f.recommendation}</td>
      <td>${f.file}</td>
      <td>${f.line}</td>
    </tr>`).join('')}
  </table>
</body>
</html>`;

  const reportPath = path.join(__dirname, '../report.html');
  fs.writeFileSync(reportPath, html, 'utf-8');
  console.log('✅ Report generated at report.html');
}

module.exports = { generate };
