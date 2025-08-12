#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const parser = require('./parser');
const rules = require('./rules');
const reporter = require('./reporter');
const terraform = require('../infra/terraform-scanner');
const ansible = require('../infra/ansible-scanner');
const cloudformation = require('../infra/cloudformation-scanner');
const groovy = require('../infra/groovy-scanner');
const dockerfile = require('../infra/docker-scanner');

function loadConfig(scanRoot) {
  const configPath = path.join(scanRoot, '.superpiperrc.json');
  if (fs.existsSync(configPath)) {
    try {
      const configContent = fs.readFileSync(configPath, 'utf-8');
      return JSON.parse(configContent);
    } catch (err) {
      console.warn('[SuperPiper] Failed to parse .superpiperrc.json:', err.message);
      return {};
    }
  }
  return {};
}

function isIgnored(filePath, ignoredFolders) {
  return ignoredFolders.some(folder =>
    filePath.includes(`/${folder}/`) || filePath.endsWith(`/${folder}`));
}

function scanFile(filePath, scanRoot) {
  const findings = [];
  let content;

  const config = loadConfig(scanRoot);
  const ignoredFolders = config.ignore || [];

  if (isIgnored(filePath, ignoredFolders)) {
    return []; // Skip ignored folders
  }

  try {
    content = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    console.error(`Failed to read ${filePath}: ${err.message}`);
    return [];
  }

  const lowerFile = filePath.toLowerCase();

  if (filePath.endsWith('.tf')) {
    return terraform.scan(content, filePath);
  }

  if (lowerFile.includes('cloudformation')) {
    return cloudformation.scan(content, filePath);
  }

  if (lowerFile.includes('dockerfile')) {
    return dockerfile.scan(content, filePath);
  }

  if (filePath.endsWith('.groovy') || lowerFile.includes('jenkinsfile')) {
    try {
      return groovy.scan(content, filePath);
    } catch (err) {
      console.error(`Groovy scan failed for ${filePath}: ${err.message}`);
      return [{
        severity: 'ERROR',
        issue: 'Groovy scanner crashed',
        recommendation: 'Check your groovy-scanner.js logic',
        file: filePath,
        line: 0
      }];
    }
  }

  if (
    (filePath.endsWith('.yml') || filePath.endsWith('.yaml')) &&
    (
      lowerFile.includes('ansible') ||
      filePath.includes('group_vars') ||
      filePath.includes('vault') ||
      filePath.includes('roles')
    )
  ) {
    return ansible.scan(content, filePath);
  }

  if (filePath.endsWith('.yml') || filePath.endsWith('.yaml') || lowerFile.includes('jenkinsfile')) {
    const parsed = parser.parse(content, filePath);
    return rules.runRules(parsed, filePath);
  }

  // Skip unsupported file types silently
  return [];
}

function walkDir(dir, callback) {
  fs.readdirSync(dir).forEach(file => {
    const fullPath = path.join(dir, file);
    if (fs.statSync(fullPath).isDirectory()) {
      walkDir(fullPath, callback);
    } else {
      callback(fullPath);
    }
  });
}

// 🚀 Entry point
const target = process.argv[2];
if (!target) {
  console.error('Usage: node index.js <path-to-file-or-directory>');
  process.exit(1);
}

let allFindings = [];

if (fs.statSync(target).isDirectory()) {
  walkDir(target, file => {
    allFindings.push(...scanFile(file, target));
  });
} else {
  allFindings = scanFile(target, path.dirname(target));
}

reporter.generate(allFindings, target);

