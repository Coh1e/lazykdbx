// Model an ordinary file and an explicit opener with synthetic data only.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lazykdbx-test-'));
const item = path.join(dir, 'sample');
let calls = 0;
function openEntry(file) {
    assert.equal(fs.readFileSync(file, 'utf8'), 'id-1');
    calls++;
    return 'synthetic content';
}
try {
    fs.writeFileSync(item, 'id-1', {flag: 'wx'});
    assert.deepEqual(fs.readdirSync(dir), ['sample']);
    assert.equal(fs.readFileSync(item, 'utf8'), 'id-1');
    assert.equal(calls, 0);
    assert.equal(openEntry(item), 'synthetic content');
    assert.equal(fs.readFileSync(item, 'utf8'), 'id-1');
    assert.equal(calls, 1);
    console.log('Ordinary reads only returned the placeholder ID.');
} finally {
    fs.unlinkSync(item);
    fs.rmdirSync(dir);
}
