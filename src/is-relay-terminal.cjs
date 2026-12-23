'use strict';

function isRelayTerminal(status) {
  return (
    status === 'AUDIT_REQUIRED' ||
    status === 'REJECTED' ||
    status === 'CANCELLED' ||
    status === 'EXPIRED'
  );
}

module.exports = isRelayTerminal;
