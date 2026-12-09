(function (root) {
  'use strict';

  const categories = [
    { id: 'food', name: 'Еда', icon: 'i-food', color: '#ff9f45', color2: '#ff6b2c' },
    { id: 'home', name: 'Квартира', icon: 'i-home', color: '#5bb6ff', color2: '#2d7bff' },
    { id: 'transport', name: 'Транспорт', icon: 'i-transport', color: '#45e0a0', color2: '#12b77a' },
    { id: 'shopping', name: 'Покупки', icon: 'i-shopping', color: '#e77bff', color2: '#b93cff' },
    { id: 'leisure', name: 'Досуг', icon: 'i-leisure', color: '#ffd84d', color2: '#ffae00' },
    // «Другое» — только на открытом телефоне, в конце списка, без лимита.
    { id: 'other', name: 'Другое', icon: 'i-other', color: '#9a9aa2', color2: '#63636b', innerOnly: true, noGoal: true }
  ];

  root.CT = root.CT || {};
  root.CT.categories = categories;

  if (typeof module === 'object' && module.exports) {
    module.exports = categories;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
