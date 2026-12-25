'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const money = require('../js/money.js');

function type(keys) {
  let value = '';
  for (const key of keys) value = money.pushKey(value, key);
  return value;
}

test('собирает сумму с копейками', () => {
  const value = type(['1', '2', '3', ',', '4', '5']);
  assert.equal(value, '123,45');
  assert.equal(money.parseInput(value), 12345);
});

test('запятая одна, знаков после неё не больше двух', () => {
  assert.equal(type(['1', ',', ',']), '1,');
  assert.equal(type(['1', ',', '2', '3', '4']), '1,23');
});

test('запятая в пустом поле даёт 0,', () => {
  assert.equal(type([',']), '0,');
  assert.equal(money.parseInput('0,'), null);
});

test('ведущий ноль заменяется цифрой', () => {
  assert.equal(type(['0', '5']), '5');
  assert.equal(type(['0', '0']), '0');
});

test('не больше семи цифр в целой части', () => {
  const value = type(['1', '2', '3', '4', '5', '6', '7', '8']);
  assert.equal(value, '1234567');
  assert.equal(money.parseInput(value), 123456700);
});

test('backspace удаляет последний символ', () => {
  assert.equal(money.pushKey('12,5', 'back'), '12,');
  assert.equal(money.pushKey('1', 'back'), '');
  assert.equal(money.pushKey('', 'back'), '');
});

test('parseInput понимает неполные копейки и отбрасывает ноль', () => {
  assert.equal(money.parseInput('7,5'), 750);
  assert.equal(money.parseInput('0,01'), 1);
  assert.equal(money.parseInput('0'), null);
  assert.equal(money.parseInput('0,00'), null);
  assert.equal(money.parseInput(''), null);
  assert.equal(money.parseInput('abc'), null);
});

test('formatInput группирует разряды', () => {
  assert.equal(money.formatInput(''), '0');
  assert.equal(money.formatInput('1234,5'), '1\u00a0234,5');
  assert.equal(money.formatInput('1234567'), '1\u00a0234\u00a0567');
});

test('formatMinor выводит рубли и копейки', () => {
  assert.equal(money.formatMinor(12000), '120');
  assert.equal(money.formatMinor(12345), '123,45');
  assert.equal(money.formatMinor(5), '0,05');
  assert.equal(money.formatMinor(-500), '\u22125');
  assert.equal(money.formatMinor(123456789), '1\u00a0234\u00a0567,89');
});
