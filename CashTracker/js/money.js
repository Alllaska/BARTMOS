(function (root, factory) {
  'use strict';

  const api = factory();

  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }

  root.CT = root.CT || {};
  root.CT.money = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MAX_RUB_DIGITS = 7;
  const GROUP_SEPARATOR = '\u00a0';

  function pushKey(value, key) {
    if (typeof value !== 'string') value = '';

    if (key === 'back') {
      return value.slice(0, -1);
    }

    if (key === ',') {
      if (value.includes(',')) return value;
      return (value === '' ? '0' : value) + ',';
    }

    if (!/^\d$/.test(key)) return value;

    const parts = value.split(',');
    const intPart = parts[0];
    const decPart = parts[1];

    if (decPart !== undefined) {
      if (decPart.length >= 2) return value;
      return value + key;
    }

    if (intPart === '0') return key;
    if (intPart.length >= MAX_RUB_DIGITS) return value;
    return value + key;
  }

  function parseInput(value) {
    if (typeof value !== 'string') return null;

    const match = /^(\d{0,7})(?:,(\d{0,2}))?$/.exec(value);
    if (!match) return null;

    const rub = match[1] ? Number(match[1]) : 0;
    const kop = match[2] ? Number((match[2] + '00').slice(0, 2)) : 0;
    const minor = rub * 100 + kop;

    return minor > 0 ? minor : null;
  }

  function groupDigits(digits) {
    return digits.replace(/\B(?=(\d{3})+(?!\d))/g, GROUP_SEPARATOR);
  }

  function formatInput(value) {
    if (!value) return '0';

    const parts = value.split(',');
    const intPart = groupDigits(parts[0] || '0');

    return parts[1] !== undefined ? intPart + ',' + parts[1] : intPart;
  }

  function formatMinor(minor) {
    const rounded = Math.round(Number(minor) || 0);
    const sign = rounded < 0 ? '\u2212' : '';
    const abs = Math.abs(rounded);
    const rub = Math.floor(abs / 100);
    const kop = abs % 100;

    return sign + groupDigits(String(rub)) + (kop ? ',' + String(kop).padStart(2, '0') : '');
  }

  return {
    MAX_RUB_DIGITS,
    pushKey,
    parseInput,
    formatInput,
    formatMinor
  };
});
