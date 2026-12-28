// Only synthetic fixtures from the companion test. No user vault input.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const k = require('kdbxweb');
const xml = require('@xmldom/xmldom');
global.DOMParser = xml.DOMParser; global.XMLSerializer = xml.XMLSerializer;
async function run() {
    const data = fs.readFileSync('input.kdbx');
    const db = await k.Kdbx.load(data.buffer.slice(data.byteOffset, data.byteOffset + data.length),
        new k.Credentials(k.ProtectedValue.fromString('synthetic-only')));
    const entries = db.groups[0].entries;
    assert.equal(entries.length, 2);
    assert.notEqual(entries[0].uuid.id, entries[1].uuid.id);
    assert.equal(entries[0].history.length, 1);
    assert.equal(entries[0].fields.get('Title'), 'same');
    assert.equal(entries[1].fields.get('Title'), 'same');
    entries[0].fields.set('Notes', 'edited by independent writer');
    fs.writeFileSync('output.kdbx', Buffer.from(await db.save()), {flag:'wx'});
}
run().catch(e => { console.error(e.message); process.exitCode = 1; });
