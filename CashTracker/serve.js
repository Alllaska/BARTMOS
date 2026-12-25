'use strict';

// Простой статический сервер без зависимостей. Нужен, если Python не установлен.
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = __dirname;
const PORT = Number(process.env.PORT) || 8080;

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8'
};

function lanAddresses() {
  const result = [];
  const nets = os.networkInterfaces();

  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === 'IPv4' && !net.internal) result.push(net.address);
    }
  }

  return result;
}

const server = http.createServer(function (request, response) {
  let pathname = '/';

  try {
    pathname = decodeURIComponent((request.url || '/').split('?')[0]);
  } catch (error) {
    response.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end('Bad request');
    return;
  }

  let file = path.join(ROOT, pathname);
  if (!file.startsWith(ROOT)) {
    response.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end('Forbidden');
    return;
  }

  fs.stat(file, function (statError, stat) {
    if (!statError && stat.isDirectory()) file = path.join(file, 'index.html');

    fs.readFile(file, function (readError, data) {
      if (readError) {
        response.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        response.end('Not found');
        return;
      }

      response.writeHead(200, {
        'Content-Type': TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream',
        'Cache-Control': 'no-cache'
      });
      response.end(data);
    });
  });
});

server.on('error', function (error) {
  if (error.code === 'EADDRINUSE') {
    console.error('Порт ' + PORT + ' уже занят. Возможно, сервер уже запущен.');
    console.error('Откройте http://localhost:' + PORT + ' или закройте старый процесс.');
  } else {
    console.error(error.message);
  }
  process.exit(1);
});

server.listen(PORT, '0.0.0.0', function () {
  console.log('CashTracker');
  console.log('  этот компьютер: http://localhost:' + PORT);

  for (const address of lanAddresses()) {
    console.log('  телефон в Wi-Fi: http://' + address + ':' + PORT);
  }

  console.log('Остановить: Ctrl+C');
});
