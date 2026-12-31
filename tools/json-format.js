// Serializes large JSON objects 1 entry per line for compact git diffs and line-based scanners.
'use strict';
const fs = require('fs');

function stringifyLinePerEntry(obj) {
  const lines = ['{'];
  const entries = Object.entries(obj);
  entries.forEach(([k, v], ei) => {
    const comma = ei < entries.length - 1 ? ',' : '';
    if (Array.isArray(v) && (k === 'banks' || k === 'states')) {
      lines.push(`${JSON.stringify(k)}:[`);
      v.forEach((item, ii) => lines.push(JSON.stringify(item) + (ii < v.length - 1 ? ',' : '')));
      lines.push(`]${comma}`);
    } else if (v && typeof v === 'object' && !Array.isArray(v) && (k === 'banks' || k === 'domains')) {
      lines.push(`${JSON.stringify(k)}:{`);
      const sub = Object.entries(v);
      sub.forEach(([sk, sv], si) => lines.push(`${JSON.stringify(sk)}:${JSON.stringify(sv)}${si < sub.length - 1 ? ',' : ''}`));
      lines.push(`}${comma}`);
    } else {
      lines.push(`${JSON.stringify(k)}:${JSON.stringify(v)}${comma}`);
    }
  });
  lines.push('}');
  return lines.join('\n') + '\n';
}

function writeLinePerEntryJson(filePath, obj) {
  fs.writeFileSync(filePath, stringifyLinePerEntry(obj));
}

module.exports = { stringifyLinePerEntry, writeLinePerEntryJson };
