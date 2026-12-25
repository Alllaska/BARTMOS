(function (root, factory) {
  'use strict';

  const api = factory();

  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }

  root.CT = root.CT || {};
  if (!root.CT.store) {
    let storage = null;
    try {
      storage = root.localStorage || null;
    } catch (error) {
      storage = null;
    }
    root.CT.store = api.createStore(storage);
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const STORAGE_KEY = 'cashtracker.v1';
  const VERSION = 2;

  function emptySettings() {
    return { incomeGoalMinor: 0, categoryGoals: {} };
  }

  function emptyState() {
    return { version: VERSION, transactions: [], settings: emptySettings() };
  }

  function isValidTransaction(tx) {
    return Boolean(
      tx &&
      typeof tx.id === 'string' &&
      tx.id.length > 0 &&
      typeof tx.categoryId === 'string' &&
      tx.categoryId.length > 0 &&
      (tx.type === 'expense' || tx.type === 'income') &&
      Number.isInteger(tx.amountMinor) &&
      tx.amountMinor > 0 &&
      typeof tx.createdAt === 'string' &&
      !Number.isNaN(Date.parse(tx.createdAt))
    );
  }

  function toGoal(value) {
    return Number.isInteger(value) && value >= 0 ? value : 0;
  }

  function normalizeSettings(raw) {
    const settings = emptySettings();
    if (!raw || typeof raw !== 'object') return settings;

    settings.incomeGoalMinor = toGoal(raw.incomeGoalMinor);

    if (raw.categoryGoals && typeof raw.categoryGoals === 'object') {
      for (const id of Object.keys(raw.categoryGoals)) {
        const goal = toGoal(raw.categoryGoals[id]);
        if (goal > 0) settings.categoryGoals[id] = goal;
      }
    }

    return settings;
  }

  function parseState(parsed) {
    if (!parsed || typeof parsed !== 'object') return null;
    if (!Array.isArray(parsed.transactions)) return null;
    if (parsed.version !== 1 && parsed.version !== VERSION) return null;

    return {
      version: VERSION,
      transactions: parsed.transactions.filter(isValidTransaction),
      settings: normalizeSettings(parsed.settings)
    };
  }

  function dayKey(value) {
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return '';

    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, '0');
    const day = String(date.getDate()).padStart(2, '0');

    return year + '-' + month + '-' + day;
  }

  function monthKey(value) {
    const key = dayKey(value);
    return key ? key.slice(0, 7) : '';
  }

  function createStore(storage) {
    let memory = null;
    let persistent = Boolean(storage);

    function readRaw() {
      if (storage) {
        try {
          return storage.getItem(STORAGE_KEY);
        } catch (error) {
          persistent = false;
        }
      }
      return memory;
    }

    function writeRaw(raw) {
      memory = raw;
      if (storage) {
        try {
          storage.setItem(STORAGE_KEY, raw);
          return;
        } catch (error) {
          persistent = false;
        }
      }
    }

    function load() {
      const raw = readRaw();
      if (!raw) return emptyState();

      try {
        const parsed = JSON.parse(raw);
        const state = parseState(parsed);
        if (!state) throw new Error('unsupported state');

        // Старое состояние без целей перезаписываем в новом формате.
        if (parsed.version !== VERSION) writeRaw(JSON.stringify(state));

        return state;
      } catch (error) {
        if (storage) {
          try {
            storage.setItem(STORAGE_KEY + '.broken', raw);
          } catch (backupError) {
            // Резервная копия необязательна: приложение продолжает работать с пустым состоянием.
          }
        }
        return emptyState();
      }
    }

    function all() {
      return load().transactions;
    }

    function settings() {
      return load().settings;
    }

    function add(transaction) {
      if (!isValidTransaction(transaction)) {
        throw new TypeError('Некорректная транзакция');
      }

      const state = load();
      state.transactions.push(transaction);
      writeRaw(JSON.stringify(state));

      return transaction;
    }

    function updateSettings(patch) {
      const state = load();
      const next = normalizeSettings(state.settings);

      if (patch && Object.prototype.hasOwnProperty.call(patch, 'incomeGoalMinor')) {
        next.incomeGoalMinor = toGoal(patch.incomeGoalMinor);
      }

      if (patch && patch.categoryGoals && typeof patch.categoryGoals === 'object') {
        for (const id of Object.keys(patch.categoryGoals)) {
          const goal = toGoal(patch.categoryGoals[id]);
          if (goal > 0) next.categoryGoals[id] = goal;
          else delete next.categoryGoals[id];
        }
      }

      state.settings = next;
      writeRaw(JSON.stringify(state));

      return next;
    }

    function totalsForDay(value) {
      const key = dayKey(value);
      const totals = { expense: 0, income: 0 };

      if (!key) return totals;

      for (const tx of load().transactions) {
        if (dayKey(tx.createdAt) !== key) continue;
        totals[tx.type] += tx.amountMinor;
      }

      return totals;
    }

    function totalsForMonth(value) {
      const key = monthKey(value);
      const totals = { expense: 0, income: 0, byCategory: {} };

      if (!key) return totals;

      for (const tx of load().transactions) {
        if (monthKey(tx.createdAt) !== key) continue;

        totals[tx.type] += tx.amountMinor;

        if (!totals.byCategory[tx.categoryId]) {
          totals.byCategory[tx.categoryId] = { expense: 0, income: 0 };
        }
        totals.byCategory[tx.categoryId][tx.type] += tx.amountMinor;
      }

      return totals;
    }

    function monthlyTotals() {
      const months = new Map();

      for (const tx of load().transactions) {
        const key = monthKey(tx.createdAt);
        if (!key) continue;

        if (!months.has(key)) months.set(key, { month: key, expense: 0, income: 0 });
        months.get(key)[tx.type] += tx.amountMinor;
      }

      return Array.from(months.values()).sort(function (a, b) {
        if (a.month < b.month) return -1;
        if (a.month > b.month) return 1;
        return 0;
      });
    }

    function recent(limit) {
      const count = Number.isInteger(limit) && limit > 0 ? limit : 5;

      return load().transactions
        .slice()
        .sort(function (a, b) {
          return Date.parse(b.createdAt) - Date.parse(a.createdAt);
        })
        .slice(0, count);
    }

    function isPersistent() {
      return persistent;
    }

    return {
      add,
      all,
      recent,
      settings,
      updateSettings,
      totalsForDay,
      totalsForMonth,
      monthlyTotals,
      dayKey,
      monthKey,
      isPersistent,
      storageKey: STORAGE_KEY
    };
  }

  return {
    createStore,
    isValidTransaction,
    dayKey,
    monthKey
  };
});
