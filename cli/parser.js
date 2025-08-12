
const yaml = require('js-yaml');

function parse(content, filePath) {
  try {
    if (filePath.endsWith('.yml') || filePath.endsWith('.yaml')) {
      return yaml.load(content);
    } else if (filePath.toLowerCase().includes('jenkinsfile')) {
      return { raw: content }; // dummy structure
    } else {
      throw new Error('Unsupported file type');
    }
  } catch (err) {
    return { error: 'Parsing error: ' + err.message };
  }
}

module.exports = { parse };
