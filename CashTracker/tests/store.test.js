'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createStore, dayKey, monthKey } = require('../js/store.js');

function fakeStorage() {
  const map = new Map();
  return {
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    }
  };
}

function transaction(id, amountMinor, date, type = 'expense') {
  return {
    id,
    type,
    categoryId: 'food',
    amountMinor,
    currency: 'RUB',
    createdAt: date.toISOString()
  };
}

test('сохраняет траты и считает итог за локальный день', () => {
  const storage = fakeStorage();
  const store = createStore(storage);
  const day = new Date(2026, 10, 29, 12, 0, 0);

  store.add(transaction('a', 125050, new Date(2026, 10, 29, 9, 0, 0)));
  store.add(transaction('b', 30000, new Date(2026, 10, 29, 22, 0, 0)));
  store.add(transaction('c', 99900, new Date(2026, 10, 28, 22, 0, 0)));

  assert.deepEqual(store.totalsForDay(day), { expense: 155050, income: 0 });
  assert.equal(store.all().length, 3);
  assert.equal(store.isPersistent(), true);
});

test('данные переживают пересоздание хранилища', () => {
  const storage = fakeStorage();
  const first = createStore(storage);
  first.add(transaction('a', 10000, new Date(2026, 10, 29, 9, 0, 0)));

  const second = createStore(storage);
  assert.equal(second.all().length, 1);
  assert.equal(second.all()[0].amountMinor, 10000);
});

test('поступления считаются отдельно', () => {
  const storage = fakeStorage();
  const store = createStore(storage);
  const day = new Date(2026, 10, 29, 12, 0, 0);

  store.add(transaction('a', 50000, new Date(2026, 10, 29, 9, 0, 0)));
  store.add(transaction('b', 300000, new Date(2026, 10, 29, 10, 0, 0), 'income'));

  assert.deepEqual(store.totalsForDay(day), { expense: 50000, income: 300000 });
});

test('некорректная транзакция не записывается', () => {
  const store = createStore(fakeStorage());

  assert.throws(() => store.add({ id: 'x' }), TypeError);
  assert.equal(store.all().length, 0);
});

test('битые данные откладываются в резервную копию', () => {
  const storage = fakeStorage();
  storage.setItem('cashtracker.v1', '{broken');

  const store = createStore(storage);

  assert.deepEqual(store.all(), []);
  assert.equal(storage.getItem('cashtracker.v1.broken'), '{broken');
});

test('dayKey использует локальную дату', () => {
  assert.equal(dayKey(new Date(2026, 10, 29, 23, 59, 0)), '2026-11-29');
  assert.equal(dayKey('не дата'), '');
});

test('monthKey берёт месяц из локальной даты', () => {
  assert.equal(monthKey(new Date(2026, 10, 1, 0, 5, 0)), '2026-11');
  assert.equal(monthKey('не дата'), '');
});

test('месячные итоги считаются по категориям и типу', () => {
  const store = createStore(fakeStorage());
  const month = new Date(2026, 10, 15, 12, 0, 0);

  store.add(transaction('a', 50000, new Date(2026, 10, 2, 9, 0, 0)));
  store.add(transaction('b', 20000, new Date(2026, 10, 20, 9, 0, 0)));
  store.add({
    id: 'c',
    type: 'income',
    categoryId: 'income',
    amountMinor: 300000,
    currency: 'RUB',
    createdAt: new Date(2026, 10, 20, 10, 0, 0).toISOString()
  });
  store.add(transaction('d', 99900, new Date(2026, 9, 31, 23, 0, 0)));

  const totals = store.totalsForMonth(month);

  assert.equal(totals.expense, 70000);
  assert.equal(totals.income, 300000);
  assert.deepEqual(totals.byCategory.food, { expense: 70000, income: 0 });
  assert.deepEqual(totals.byCategory.income, { expense: 0, income: 300000 });
});

test('цели сохраняются и переживают пересоздание хранилища', () => {
  const storage = fakeStorage();
  const first = createStore(storage);

  first.updateSettings({ incomeGoalMinor: 15000000 });
  first.updateSettings({ categoryGoals: { food: 3000000, home: 5000000 } });

  const second = createStore(storage);
  const settings = second.settings();

  assert.equal(settings.incomeGoalMinor, 15000000);
  assert.deepEqual(settings.categoryGoals, { food: 3000000, home: 5000000 });
});

test('нулевая цель удаляет категорию, мусор не записывается', () => {
  const store = createStore(fakeStorage());

  store.updateSettings({ categoryGoals: { food: 100000, home: 200000 } });
  const settings = store.updateSettings({ categoryGoals: { food: 0, shopping: -5 } });

  assert.deepEqual(settings.categoryGoals, { home: 200000 });
  assert.equal(store.updateSettings({ incomeGoalMinor: 'много' }).incomeGoalMinor, 0);
});

test('состояние версии 1 мигрирует без потери трат', () => {
  const storage = fakeStorage();
  storage.setItem('cashtracker.v1', JSON.stringify({
    version: 1,
    transactions: [transaction('a', 42000, new Date(2026, 10, 29, 9, 0, 0))]
  }));

  const store = createStore(storage);

  assert.equal(store.all().length, 1);
  assert.deepEqual(store.settings(), { incomeGoalMinor: 0, categoryGoals: {} });

  const saved = JSON.parse(storage.getItem('cashtracker.v1'));
  assert.equal(saved.version, 2);
});

test('recent отдаёт последние записи по времени', () => {
  const store = createStore(fakeStorage());

  store.add(transaction('a', 10000, new Date(2026, 10, 29, 9, 0, 0)));
  store.add(transaction('b', 20000, new Date(2026, 10, 29, 11, 0, 0)));
  store.add(transaction('c', 30000, new Date(2026, 10, 29, 10, 0, 0)));

  assert.deepEqual(store.recent(2).map((tx) => tx.id), ['b', 'c']);
});

test('monthlyTotals группирует траты и доход по месяцам', () => {
  const store = createStore(fakeStorage());

  store.add(transaction('a', 125050, new Date(2026, 8, 4, 9, 0, 0)));
  store.add(transaction('b', 30000, new Date(2026, 8, 20, 9, 0, 0)));
  store.add({
    id: 'c',
    type: 'income',
    categoryId: 'income',
    amountMinor: 500000,
    currency: 'RUB',
    createdAt: new Date(2026, 8, 5, 10, 0, 0).toISOString()
  });
  store.add(transaction('d', 70000, new Date(2026, 9, 2, 9, 0, 0)));
  store.add(transaction('e', 15000, new Date(2026, 10, 29, 9, 0, 0)));

  assert.deepEqual(store.monthlyTotals(), [
    { month: '2026-09', expense: 155050, income: 500000 },
    { month: '2026-10', expense: 70000, income: 0 },
    { month: '2026-11', expense: 15000, income: 0 }
  ]);
});

test('monthlyTotals возвращает пустой список без записей', () => {
  assert.deepEqual(createStore(fakeStorage()).monthlyTotals(), []);
});
