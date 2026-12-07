#!/usr/bin/env node
/* Mock API server สำหรับฝึก Postman — ไม่ต้อง npm install (ใช้ Node 18+ อย่างเดียว)
   รัน:  node server.js            (พอร์ต 3000)   หรือ  PORT=8080 node server.js
   ใช้ engine.js ตัวเดียวกับเว็บเดโม จึงตอบเหมือนกันทุกประการ  ข้อมูลสมมติ หายเมื่อปิดโปรแกรม */
const http = require('http');
const os = require('os');
const { createEngine } = require('./engine.js');
const engine = createEngine();
const port = Number(process.env.PORT || 3000);
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': 'GET,POST,PUT,DELETE,OPTIONS' };

engine.reset().then(() => {
  http.createServer((req, res) => {
    if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', async () => {
      const r = await engine.request({ method: req.method, url: req.url, headers: req.headers, body: raw });
      const h = { 'content-type': 'application/json; charset=utf-8', ...CORS, ...r.headers };
      if (r.headers && r.headers['content-type']) h['content-type'] = r.headers['content-type'] + '; charset=utf-8';
      res.writeHead(r.status, h);
      res.end(JSON.stringify(r.body, null, 2));
      console.log(new Date().toLocaleTimeString('th-TH'), req.method, req.url.slice(0, 90), '->', r.status);
    });
  }).listen(port, '0.0.0.0', () => {
    console.log('Thai Health Chain mock API พร้อมที่ http://localhost:' + port + '  (ข้อมูลสมมติเท่านั้น)');
    const ips = Object.values(os.networkInterfaces()).flat().filter((i) => i.family === 'IPv4' && !i.internal).map((i) => i.address);
    if (ips.length) console.log('เครื่องอื่นในห้องเรียนใช้: ' + ips.map((a) => 'http://' + a + ':' + port).join('  '));
    console.log('รีเซ็ตข้อมูล: POST /admin/reset');
  });
});
