'use strict';

/**
 * Map a supervised relay status to its Indonesian label.
 * @param {unknown} status
 * @returns {string}
 */
function relayLabel(status) {
  if (typeof status !== 'string') {
    return 'Tidak diketahui';
  }

  switch (status) {
    case 'AWAITING_RESULT':
      return 'Menunggu';
    case 'AUDIT_REQUIRED':
      return 'Perlu ditinjau';
    case 'CANCELLED':
      return 'Dibatalkan';
    case 'EXPIRED':
      return 'Kedaluwarsa';
    case 'REJECTED':
      return 'Ditolak';
    default:
      return 'Tidak diketahui';
  }
}

module.exports = relayLabel;
