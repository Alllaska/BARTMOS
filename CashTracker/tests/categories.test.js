'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const categories = require('../js/categories.js');

test('«Другое» идёт последним, только для открытого телефона и без цели', () => {
  const last = categories[categories.length - 1];

  assert.equal(last.id, 'other');
  assert.equal(last.name, 'Другое');
  assert.equal(last.innerOnly, true);
  assert.equal(last.noGoal, true);
});

test('на кольце внешнего экрана ровно пять категорий', () => {
  const ring = categories.filter((category) => !category.innerOnly);

  assert.equal(ring.length, 5);
  assert.deepEqual(
    ring.map((category) => category.id),
    ['food', 'home', 'transport', 'shopping', 'leisure']
  );
});

test('в целях нет категорий без лимита', () => {
  const goals = categories.filter((category) => !category.noGoal);

  assert.equal(goals.length, 5);
  assert.ok(!goals.some((category) => category.id === 'other'));
});

test('у каждой категории есть id, имя, иконка и цвет', () => {
  for (const category of categories) {
    assert.equal(typeof category.id, 'string');
    assert.ok(category.id.length > 0);
    assert.ok(category.name.length > 0);
    assert.match(category.icon, /^i-/);
    assert.match(category.color, /^#[0-9a-f]{6}$/i);
    assert.match(category.color2, /^#[0-9a-f]{6}$/i);
  }
});
