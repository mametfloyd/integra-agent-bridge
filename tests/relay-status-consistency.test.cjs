'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const isRelayTerminal = require('../src/is-relay-terminal.cjs');
const relayLabel = require('../src/relay-label.cjs');

const STATUS_CASES = [
  { status: 'AUDIT_REQUIRED', terminal: true },
  { status: 'REJECTED', terminal: true },
  { status: 'CANCELLED', terminal: true },
  { status: 'EXPIRED', terminal: true },
  { status: 'AWAITING_RESULT', terminal: false },
];

test('relay statuses have distinct nonempty Indonesian labels and consistent terminal flags', () => {
  const unknownLabel = relayLabel('UNKNOWN');
  assert.equal(isRelayTerminal('UNKNOWN'), false);

  const seenLabels = new Set();

  for (const { status, terminal } of STATUS_CASES) {
    assert.equal(isRelayTerminal(status), terminal, `unexpected terminal state for ${status}`);

    const label = relayLabel(status);
    assert.equal(typeof label, 'string', `label for ${status} must be a string`);

    const trimmed = label.trim();
    assert.ok(trimmed.length > 0, `label for ${status} must be nonempty`);
    assert.notEqual(trimmed, status, `label for ${status} must be localized`);
    assert.notEqual(label, unknownLabel, `label for ${status} must differ from UNKNOWN fallback`);
    assert.equal(seenLabels.has(trimmed), false, `label for ${status} must be distinct`);
    seenLabels.add(trimmed);
  }

  assert.equal(seenLabels.size, STATUS_CASES.length);
  assert.deepEqual(
    STATUS_CASES.filter(({ status }) => !isRelayTerminal(status)).map(({ status }) => status),
    ['AWAITING_RESULT']
  );
});
