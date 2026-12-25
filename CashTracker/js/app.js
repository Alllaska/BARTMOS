(function () {
  'use strict';

  const CT = window.CT;
  const categories = CT.categories;
  const money = CT.money;
  const store = CT.store;

  const homeEl = document.getElementById('home');
  const orbitEl = document.getElementById('orbit');
  const todayAmountEl = document.getElementById('today-amount');

  const dashEl = document.getElementById('dash');
  const dashMonthEl = document.getElementById('dash-month');
  const dashTodayEl = document.getElementById('dash-today');
  const dashGoalsBtn = document.getElementById('dash-goals');
  const dashIncomeBtn = document.getElementById('dash-income');
  const dashCatListEl = document.getElementById('dash-cat-list');
  const recentListEl = document.getElementById('recent-list');
  const monthsListEl = document.getElementById('months-list');
  const earnedValueEl = document.getElementById('earned-value');
  const earnedBarEl = document.getElementById('earned-bar');
  const earnedOverBarEl = document.getElementById('earned-over-bar');
  const earnedNoteEl = document.getElementById('earned-note');
  const spentValueEl = document.getElementById('spent-value');
  const spentBarEl = document.getElementById('spent-bar');
  const spentNoteEl = document.getElementById('spent-note');

  const goalsEl = document.getElementById('goals');
  const goalsCloseBtn = document.getElementById('goals-close');
  const goalIncomeEl = document.getElementById('goal-income');
  const goalCatsEl = document.getElementById('goal-cats');

  const entryEl = document.getElementById('entry');
  const entryNameEl = document.getElementById('entry-cat-name');
  const entryKindEl = document.getElementById('entry-kind');
  const entryResetBtn = document.getElementById('entry-reset');
  const amountEl = document.getElementById('amount');
  const amountBoxEl = document.getElementById('amount-box');
  const saveBtn = document.getElementById('entry-save');
  const backBtn = document.getElementById('entry-back');
  const keypadEl = document.getElementById('keypad');
  const toastEl = document.getElementById('toast');

  const KEYS = ['1', '2', '3', '4', '5', '6', '7', '8', '9', ',', '0', 'back'];
  const RING_RADIUS = 26;
  const RING_CENTER_Y = 42;
  const START_ANGLE = 90;
  const MONTHS = [
    'Январь', 'Февраль', 'Март', 'Апрель', 'Май', 'Июнь',
    'Июль', 'Август', 'Сентябрь', 'Октябрь', 'Ноябрь', 'Декабрь'
  ];
  const INCOME = {
    id: 'income',
    name: 'Доход',
    icon: 'i-food',
    color: '#45e0a0',
    color2: '#12b77a'
  };
  const INNER_SCREEN_RATIO = 1.5;

  let currentScreen = 'outer';
  let view = 'base';
  let returnView = 'base';
  let entryMode = 'expense';
  let activeCategory = null;
  let goalTarget = null;
  let input = '';
  let toastTimer = null;
  let saveLock = false;
  let resizeTimer = null;
  let clockTimer = null;
  let lastDayKey = '';
  let lastMonthKey = '';

  function haptic(pattern) {
    if (!navigator.vibrate) return;
    if (navigator.userActivation && !navigator.userActivation.isActive) return;
    try {
      navigator.vibrate(pattern);
    } catch (error) {
      // Вибрация необязательна.
    }
  }

  function rub(minor) {
    return money.formatMinor(minor) + ' ₽';
  }

  function categoryById(id) {
    return categories.find(function (category) {
      return category.id === id;
    }) || null;
  }

  // На внешнем экране — только основные категории, без «Другое».
  function ringCategories() {
    return categories.filter(function (category) {
      return !category.innerOnly;
    });
  }

  // В целях нет категорий без лимита (например, «Другое»).
  function goalCategories() {
    return categories.filter(function (category) {
      return !category.noGoal;
    });
  }

  function inputFromMinor(minor) {
    const rubles = Math.floor(minor / 100);
    const kopecks = minor % 100;
    return String(rubles) + (kopecks ? ',' + String(kopecks).padStart(2, '0') : '');
  }

  function makeId() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      try {
        return window.crypto.randomUUID();
      } catch (error) {
        // Переходим к резервному варианту.
      }
    }
    return 'tx-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
  }

  function screenMode() {
    const width = window.innerWidth || 0;
    const height = window.innerHeight || 0;
    if (!width || !height) return 'outer';
    return height / width >= INNER_SCREEN_RATIO ? 'inner' : 'outer';
  }

  /* ---------- Внешний экран: категории ---------- */

  function categoryPositions() {
    return ringCategories().map(function (category, index) {
      const angle = (START_ANGLE + index * 72) * Math.PI / 180;
      return {
        x: 50 + RING_RADIUS * Math.cos(angle),
        y: RING_CENTER_Y + RING_RADIUS * Math.sin(angle)
      };
    });
  }

  function renderHome() {
    const positions = categoryPositions();
    const fragment = document.createDocumentFragment();

    ringCategories().forEach(function (category, index) {
      const button = document.createElement('button');
      const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
      const label = document.createElement('span');

      button.type = 'button';
      button.className = 'cat';
      button.dataset.id = category.id;
      button.style.setProperty('--x', positions[index].x.toFixed(2) + '%');
      button.style.setProperty('--y', positions[index].y.toFixed(2) + '%');
      button.style.setProperty('--c', category.color);
      button.style.setProperty('--c2', category.color2);
      button.style.setProperty('--i', String(index));
      button.setAttribute('aria-label', category.name + ' — добавить трату');

      icon.setAttribute('class', 'cat-icon');
      icon.setAttribute('viewBox', '0 0 24 24');
      icon.setAttribute('aria-hidden', 'true');
      use.setAttribute('href', '#' + category.icon);
      icon.appendChild(use);

      label.className = 'cat-name';
      label.textContent = category.name;

      button.appendChild(icon);
      button.appendChild(label);
      button.addEventListener('click', function () {
        openExpense(category);
      });

      fragment.appendChild(button);
    });

    orbitEl.replaceChildren(fragment);

    homeEl.classList.add('intro');
    window.setTimeout(function () {
      homeEl.classList.remove('intro');
    }, 1100);
  }

  function renderToday() {
    const totals = store.totalsForDay(new Date());
    todayAmountEl.textContent = totals.expense
      ? '\u2212' + rub(totals.expense)
      : '0 ₽';
  }

  function pulseCategory(categoryId) {
    const button = orbitEl.querySelector('[data-id="' + categoryId + '"]');
    if (!button) return;

    button.classList.remove('saved');
    void button.offsetWidth;
    button.classList.add('saved');
    window.setTimeout(function () {
      button.classList.remove('saved');
    }, 700);
  }

  /* ---------- Внутренний экран: сводка ---------- */

  function setBar(element, ratio) {
    const safe = Number.isFinite(ratio) && ratio > 0 ? ratio : 0;
    element.style.width = (Math.min(safe, 1) * 100).toFixed(1) + '%';
  }

  function buildBar(fillClass, ratio) {
    const bar = document.createElement('span');
    const fill = document.createElement('i');
    bar.className = 'bar';
    fill.className = 'bar-fill ' + fillClass;
    setBar(fill, ratio);
    bar.appendChild(fill);
    return bar;
  }

  function renderDash() {
    const now = new Date();
    const totals = store.totalsForMonth(now);
    const today = store.totalsForDay(now);
    const settings = store.settings();
    const incomeGoal = settings.incomeGoalMinor;
    const budget = goalCategories().reduce(function (sum, category) {
      return sum + (settings.categoryGoals[category.id] || 0);
    }, 0);

    dashMonthEl.textContent = MONTHS[now.getMonth()];
    dashTodayEl.textContent = 'Сегодня ' + (today.expense ? '\u2212' + rub(today.expense) : '0 ₽');

    earnedValueEl.textContent = rub(totals.income);
    setBar(earnedBarEl, incomeGoal ? totals.income / incomeGoal : 0);
    // Перевыполнение цели показываем отдельной золотой полосой поверх основной.
    setBar(earnedOverBarEl, incomeGoal && totals.income > incomeGoal
      ? (totals.income - incomeGoal) / incomeGoal
      : 0);
    if (!incomeGoal) {
      earnedNoteEl.textContent = 'Цель не задана';
    } else if (totals.income >= incomeGoal) {
      earnedNoteEl.textContent = 'Цель ' + rub(incomeGoal) + ' · выполнено';
    } else {
      earnedNoteEl.textContent = Math.round(totals.income / incomeGoal * 100) + '% из ' + rub(incomeGoal);
    }

    spentValueEl.textContent = rub(totals.expense);
    setBar(spentBarEl, budget ? totals.expense / budget : 0);
    spentBarEl.classList.toggle('over', Boolean(budget) && totals.expense > budget);
    if (!budget) {
      spentNoteEl.textContent = 'Лимиты не заданы';
    } else if (totals.expense > budget) {
      spentNoteEl.textContent = 'Перерасход ' + rub(totals.expense - budget);
    } else {
      spentNoteEl.textContent = 'Осталось ' + rub(budget - totals.expense) + ' из ' + rub(budget);
    }

    renderDashCategories(totals, settings);
    renderRecent();
    renderMonths();
  }

  function renderDashCategories(totals, settings) {
    const fragment = document.createDocumentFragment();

    categories.forEach(function (category) {
      const bucket = totals.byCategory[category.id];
      const spent = bucket ? bucket.expense : 0;
      const goal = settings.categoryGoals[category.id] || 0;

      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'cat-row';
      row.dataset.id = category.id;
      row.style.setProperty('--c', category.color);
      row.setAttribute('aria-label', category.name + ': ' + rub(spent) + '. Добавить трату');

      const head = document.createElement('span');
      head.className = 'row-head';

      const dot = document.createElement('span');
      dot.className = 'row-dot';

      const name = document.createElement('span');
      name.className = 'row-name';
      name.textContent = category.name;

      const value = document.createElement('span');
      value.className = 'row-value';
      value.textContent = rub(spent);

      head.appendChild(dot);
      head.appendChild(name);
      head.appendChild(value);
      row.appendChild(head);

      if (goal) {
        const ratio = spent / goal;
        row.appendChild(buildBar('', ratio));

        const note = document.createElement('span');
        note.className = 'row-note';
        note.textContent = spent > goal
          ? 'перерасход ' + rub(spent - goal)
          : 'из ' + rub(goal) + ' · ' + Math.round(ratio * 100) + '%';
        row.appendChild(note);

        if (spent > goal) row.classList.add('over');
      } else {
        const note = document.createElement('span');
        note.className = 'row-note';
        note.textContent = category.noGoal ? 'без плана' : 'лимит не задан';
        row.appendChild(note);
      }

      row.addEventListener('click', function () {
        openExpense(category);
      });

      fragment.appendChild(row);
    });

    dashCatListEl.replaceChildren(fragment);
  }

  function renderRecent() {
    const items = store.recent(4);

    if (!items.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-note';
      empty.textContent = 'Пока нет записей';
      recentListEl.replaceChildren(empty);
      return;
    }

    const fragment = document.createDocumentFragment();

    items.forEach(function (tx) {
      const category = tx.type === 'income' ? INCOME : categoryById(tx.categoryId) || INCOME;
      const row = document.createElement('div');
      row.className = 'recent-row';
      row.style.setProperty('--c', category.color);

      const dot = document.createElement('span');
      dot.className = 'row-dot';

      const name = document.createElement('span');
      name.className = 'recent-name';
      name.textContent = category.name;

      const time = document.createElement('span');
      time.className = 'recent-time';
      const created = new Date(tx.createdAt);
      time.textContent = store.dayKey(created) === store.dayKey(new Date())
        ? String(created.getHours()).padStart(2, '0') + ':' + String(created.getMinutes()).padStart(2, '0')
        : String(created.getDate()).padStart(2, '0') + '.' + String(created.getMonth() + 1).padStart(2, '0');

      const amount = document.createElement('span');
      amount.className = 'recent-value ' + tx.type;
      amount.textContent = (tx.type === 'income' ? '+' : '\u2212') + rub(tx.amountMinor);

      row.appendChild(dot);
      row.appendChild(name);
      row.appendChild(time);
      row.appendChild(amount);
      fragment.appendChild(row);
    });

    recentListEl.replaceChildren(fragment);
  }

  /* ---------- История по месяцам ---------- */

  function monthTitle(key) {
    const parts = String(key).split('-');
    const name = MONTHS[Number(parts[1]) - 1] || key;
    const year = parts[0];

    return year === String(new Date().getFullYear()) ? name : name + ' ' + year;
  }

  function renderMonths() {
    const months = store.monthlyTotals().reverse();

    if (!months.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-note';
      empty.textContent = 'Пока нет данных';
      monthsListEl.replaceChildren(empty);
      return;
    }

    const maxExpense = months.reduce(function (max, item) {
      return item.expense > max ? item.expense : max;
    }, 0);
    const currentKey = store.monthKey(new Date());
    const fragment = document.createDocumentFragment();

    months.forEach(function (item) {
      const row = document.createElement('div');
      row.className = 'month-row';
      if (item.month === currentKey) row.classList.add('current');

      const head = document.createElement('div');
      head.className = 'month-head';

      const name = document.createElement('span');
      name.className = 'month-name';
      name.textContent = monthTitle(item.month);

      const values = document.createElement('span');
      values.className = 'month-values';

      const income = document.createElement('span');
      income.className = 'month-income';
      income.textContent = '+' + rub(item.income);

      const expense = document.createElement('span');
      expense.className = 'month-expense';
      expense.textContent = '\u2212' + rub(item.expense);

      values.appendChild(income);
      values.appendChild(expense);
      head.appendChild(name);
      head.appendChild(values);
      row.appendChild(head);

      if (maxExpense > 0) row.appendChild(buildBar('spent', item.expense / maxExpense));

      fragment.appendChild(row);
    });

    monthsListEl.replaceChildren(fragment);
  }

  /* ---------- Цели ---------- */

  function goalRow(category, value, target) {
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'goal-row';
    row.dataset.goal = target;
    row.style.setProperty('--c', category.color);

    const dot = document.createElement('span');
    dot.className = 'row-dot';

    const name = document.createElement('span');
    name.className = 'goal-name';
    name.textContent = category.name;

    const amount = document.createElement('span');
    amount.className = 'goal-value' + (value ? '' : ' empty');
    amount.textContent = value ? rub(value) : 'не задано';

    const chevron = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    chevron.setAttribute('class', 'chevron');
    chevron.setAttribute('viewBox', '0 0 24 24');
    chevron.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', 'M9 5l7 7-7 7');
    chevron.appendChild(path);

    row.appendChild(dot);
    row.appendChild(name);
    row.appendChild(amount);
    row.appendChild(chevron);

    row.addEventListener('click', function () {
      openGoal(target);
    });

    return row;
  }

  function renderGoals() {
    const settings = store.settings();

    goalIncomeEl.replaceChildren(goalRow(INCOME, settings.incomeGoalMinor, 'income'));

    const fragment = document.createDocumentFragment();
    goalCategories().forEach(function (category) {
      fragment.appendChild(goalRow(category, settings.categoryGoals[category.id] || 0, category.id));
    });
    goalCatsEl.replaceChildren(fragment);
  }

  /* ---------- Ввод суммы ---------- */

  function buildKeypad() {
    const fragment = document.createDocumentFragment();

    KEYS.forEach(function (key) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'key';
      button.dataset.key = key;
      button.textContent = key === 'back' ? '⌫' : key;

      if (key === 'back') button.setAttribute('aria-label', 'Стереть');
      if (key === ',') button.setAttribute('aria-label', 'Запятая');

      if (window.PointerEvent) {
        // Срабатываем сразу на касании: быстрые серии нажатий не теряются,
        // даже если браузер не успевает синтезировать click.
        button.addEventListener('pointerdown', function (event) {
          if (!event.isPrimary) return;
          if (event.pointerType === 'mouse' && event.button !== 0) return;
          pressKey(key);
        });
        // click с detail 0 приходит с клавиатуры или от средств доступности.
        button.addEventListener('click', function (event) {
          if (event.detail !== 0) return;
          pressKey(key);
        });
      } else {
        button.addEventListener('click', function () {
          pressKey(key);
        });
      }

      fragment.appendChild(button);
    });

    keypadEl.replaceChildren(fragment);
  }

  function updateAmount() {
    const display = money.formatInput(input);
    const valid = Boolean(money.parseInput(input));

    amountEl.textContent = display;
    amountEl.classList.toggle('empty', input === '');
    amountEl.classList.toggle('small', display.length > 9);
    amountEl.classList.toggle('tiny', display.length > 10);
    saveBtn.classList.toggle('is-dim', !valid);
  }

  function pressKey(key) {
    if (!activeCategory) return;

    const next = money.pushKey(input, key);
    if (next === input) return;

    input = next;
    updateAmount();
    haptic(5);
  }

  function openEntry(options) {
    entryMode = options.mode;
    activeCategory = options.category;
    goalTarget = options.goalTarget || null;
    input = options.input || '';
    saveLock = false;
    returnView = view === 'goals' ? 'goals' : 'base';

    entryEl.style.setProperty('--c', options.category.color);
    entryEl.style.setProperty('--c2', options.category.color2);
    entryNameEl.textContent = options.category.name;
    entryKindEl.textContent = '· ' + options.kind;
    entryResetBtn.hidden = options.mode !== 'goal';

    updateAmount();

    view = 'entry';
    applyView();
    entryEl.classList.remove('enter');
    void entryEl.offsetWidth;
    entryEl.classList.add('enter');
  }

  function openExpense(category) {
    openEntry({ mode: 'expense', kind: 'расход', category: category });
  }

  function openIncome() {
    openEntry({ mode: 'income', kind: 'доход', category: INCOME });
  }

  function openGoal(target) {
    const settings = store.settings();
    const category = target === 'income' ? INCOME : categoryById(target);
    if (!category) return;

    const current = target === 'income'
      ? settings.incomeGoalMinor
      : settings.categoryGoals[target] || 0;

    openEntry({
      mode: 'goal',
      kind: 'цель',
      category: category,
      goalTarget: target,
      input: current > 0 ? inputFromMinor(current) : ''
    });
  }

  function closeEntry() {
    view = returnView;
    activeCategory = null;
    goalTarget = null;
    input = '';
    saveLock = false;
    entryEl.classList.remove('enter');

    if (view === 'goals') renderGoals();
    applyView();
    renderToday();
    renderDash();
  }

  function shakeAmount() {
    amountBoxEl.classList.remove('shake');
    void amountBoxEl.offsetWidth;
    amountBoxEl.classList.add('shake');
    haptic(24);
  }

  function showToast(text, duration) {
    window.clearTimeout(toastTimer);
    toastEl.textContent = text;
    toastEl.classList.add('show');
    toastTimer = window.setTimeout(function () {
      toastEl.classList.remove('show');
    }, duration || 1900);
  }

  function applyGoal(amountMinor) {
    try {
      if (goalTarget === 'income') {
        store.updateSettings({ incomeGoalMinor: amountMinor });
      } else {
        const patch = { categoryGoals: {} };
        patch.categoryGoals[goalTarget] = amountMinor;
        store.updateSettings(patch);
      }
    } catch (error) {
      showToast('Не удалось сохранить цель', 2600);
      return;
    }

    haptic(10);
    view = 'goals';
    renderGoals();
    renderDash();
    applyView();
    showToast(amountMinor ? 'Цель обновлена' : 'Цель сброшена');
  }

  function saveGoal() {
    if (saveLock) return;

    const amountMinor = money.parseInput(input);
    if (amountMinor === null) {
      shakeAmount();
      return;
    }

    saveLock = true;
    applyGoal(amountMinor);
    saveLock = false;
  }

  function saveEntry() {
    if (saveLock || !activeCategory) return;

    if (entryMode === 'goal') {
      saveGoal();
      return;
    }

    const amountMinor = money.parseInput(input);
    if (!amountMinor) {
      shakeAmount();
      return;
    }

    saveLock = true;
    const category = activeCategory;
    const type = entryMode;

    try {
      store.add({
        id: makeId(),
        type: type,
        categoryId: category.id,
        amountMinor: amountMinor,
        currency: 'RUB',
        createdAt: new Date().toISOString()
      });
    } catch (error) {
      saveLock = false;
      showToast('Не удалось сохранить запись', 2600);
      return;
    }

    haptic([8, 28, 12]);
    closeEntry();
    pulseCategory(category.id);

    const sign = type === 'income' ? '+' : '\u2212';
    if (store.isPersistent()) {
      showToast(sign + rub(amountMinor) + ' · ' + category.name);
    } else {
      showToast('Сохранено до закрытия: хранилище недоступно', 3600);
    }
  }

  /* ---------- Экраны ---------- */

  function applyView() {
    const inner = currentScreen === 'inner';

    homeEl.hidden = inner || view !== 'base';
    dashEl.hidden = !inner || view !== 'base';
    goalsEl.hidden = !inner || view !== 'goals';
    entryEl.hidden = view !== 'entry';
  }

  function syncScreen() {
    const mode = screenMode();
    const changed = mode !== currentScreen;
    currentScreen = mode;
    document.documentElement.dataset.screen = mode;

    if (!changed) return;
    if (mode === 'outer' && view === 'goals') view = 'base';

    applyView();
    renderToday();
    renderDash();
  }

  // Некоторые оболочки (например, внешний экран Z Flip) отдают странице
  // ширину больше видимой. Тогда содержимое уезжает вправо и обрезается.
  // Прижимаем приложение к реально видимой ширине окна.
  function fitViewport() {
    const root = document.documentElement;
    const viewport = window.visualViewport;
    if (!viewport || !viewport.width) {
      root.style.removeProperty('--app-w');
      return;
    }

    const layoutWidth = root.clientWidth || window.innerWidth || 0;
    const visibleWidth = Math.round(viewport.width);

    if (visibleWidth > 0 && layoutWidth - visibleWidth > 1) {
      root.style.setProperty('--app-w', visibleWidth + 'px');
    } else {
      root.style.removeProperty('--app-w');
    }
  }

  function onViewportChange() {
    fitViewport();
    window.clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(function () {
      fitViewport();
      syncScreen();
    }, 120);
  }

  // Следим за календарём телефона: в полночь день и месяц меняются сами.
  // Прошлый месяц при этом никуда не пропадает — он остаётся в истории,
  // потому что итоги по месяцам считаются из записей на лету.
  function refreshCalendar() {
    const now = new Date();
    const day = store.dayKey(now);
    const month = store.monthKey(now);
    if (day === lastDayKey && month === lastMonthKey) return;

    lastDayKey = day;
    lastMonthKey = month;

    renderToday();
    renderDash();
    if (view === 'goals') renderGoals();
  }

  function onKeydown(event) {
    if (entryEl.hidden) return;

    if (event.key === 'Escape') {
      event.preventDefault();
      closeEntry();
      return;
    }

    if (event.key === 'Enter') {
      event.preventDefault();
      saveEntry();
      return;
    }

    if (event.key === 'Backspace') {
      event.preventDefault();
      pressKey('back');
      return;
    }

    if (event.key === ',' || event.key === '.') {
      event.preventDefault();
      pressKey(',');
      return;
    }

    if (/^\d$/.test(event.key)) {
      event.preventDefault();
      pressKey(event.key);
    }
  }

  saveBtn.addEventListener('click', saveEntry);
  backBtn.addEventListener('click', closeEntry);
  entryResetBtn.addEventListener('click', function () {
    haptic(10);
    applyGoal(0);
  });
  dashGoalsBtn.addEventListener('click', function () {
    renderGoals();
    view = 'goals';
    applyView();
  });
  dashIncomeBtn.addEventListener('click', openIncome);
  goalsCloseBtn.addEventListener('click', function () {
    view = 'base';
    applyView();
    renderDash();
  });

  document.addEventListener('keydown', onKeydown);

  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) refreshCalendar();
  });

  window.addEventListener('storage', function (event) {
    if (event.key !== store.storageKey) return;
    renderToday();
    renderDash();
  });

  window.addEventListener('resize', onViewportChange);
  window.addEventListener('orientationchange', onViewportChange);
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', onViewportChange);
  }

  fitViewport();
  currentScreen = screenMode();
  document.documentElement.dataset.screen = currentScreen;

  lastDayKey = store.dayKey(new Date());
  lastMonthKey = store.monthKey(new Date());
  clockTimer = window.setInterval(refreshCalendar, 30000);
  window.addEventListener('focus', refreshCalendar);

  renderHome();
  buildKeypad();
  renderToday();
  renderDash();
  applyView();

  if (!store.isPersistent()) {
    showToast('Хранилище недоступно: записи не сохранятся', 4200);
  }

  if ('serviceWorker' in navigator && /^https?:$/.test(window.location.protocol)) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('./sw.js').catch(function () {
        // Офлайн-режим необязателен для работы приложения.
      });
    });
  }
})();
