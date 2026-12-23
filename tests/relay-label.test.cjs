'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const relayLabel = require('../src/relay-label.cjs');

for (const [status, label] of Object.entries({
    AWAITING_RESULT: 'Menunggu',
    AUDIT_REQUIRED: 'Perlu ditinjau',
    CANCELLED: 'Dibatalkan',
    EXPIRED: 'Kedaluwarsa',
    REJECTED: 'Ditolak'
})) {
    test('Indonesian relay label for ' + status, () => assert.equal(relayLabel(status), label));
}

test('unrecognized strings and non-primitive inputs never match', () => {
    const hostile = { toString() { throw Error('unexpected coercion'); } };
    for (const value of ['', 'expired', 'EXPIRED ', 'constructor', '__proto__', null,
        undefined, false, 0, Symbol(), new String('EXPIRED'), ['EXPIRED'], hostile]) {
        assert.equal(relayLabel(value), 'Tidak diketahui');
    }
});
