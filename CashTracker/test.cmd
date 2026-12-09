@echo off
setlocal
cd /d "%~dp0"
node --test tests\money.test.js tests\store.test.js tests\categories.test.js
