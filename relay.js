// ws-relay: WebSocket -> TCP relay with secret path, logging, per-IP cap, daily cap.
const http = require('http');
const net = require('net');
const dns = require('dns');
const crypto = require('crypto');
const fs = require('fs');

const PORT = process.env.PORT || 8100;
const HOST = '0.0.0.0';
const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const SECRET = process.env.RELAY_SECRET;
if (!SECRET || SECRET.length < 24) { console.error('RELAY_SECRET missing or shorter than 24 chars'); process.exit(1); }
const DAILY_LIMIT = 300 * 1024 * 1024; // 300 MB/day (UTC)
const MONTHLY_LIMIT = 5 * 1024 * 1024 * 1024; // 5 GB/month hard cap (UTC), counts both directions; alert at 4 GB in __stats
// counters are in memory: a restart or spin-down resets them, so uptimeSec in __stats shows resets
const MAX_CONN_PER_IP = parseInt(process.env.MAX_CONN_PER_IP || '5', 10);
const MAX_CONN_TOTAL = parseInt(process.env.MAX_CONN_TOTAL || '20', 10); // global cap: per-IP limits are useless behind rotating-IP egress

let dayStart = Date.now();
let totalConns = 0;
let dayBytes = 0;
let monthKey = new Date().toISOString().slice(0, 7);
let monthBytes = 0;
function roll() {
  if (Date.now() - dayStart > 86400000) { dayStart = Date.now(); dayBytes = 0; }
  const mk = new Date().toISOString().slice(0, 7);
  if (mk !== monthKey) { monthKey = mk; monthBytes = 0; }
}
function count(n) { dayBytes += n; monthBytes += n; }
const connByIp = new Map();
const badKeys = new Map(); // ip -> {n, until}
function banned(ip) { const b = badKeys.get(ip); return b && b.until > Date.now(); }
function strike(ip) { const b = badKeys.get(ip) || { n: 0, until: 0 }; b.n++; if (b.n >= 5) { b.until = Date.now() + 3600000; b.n = 0; } badKeys.set(ip, b); }

const logBuf = [];
function log(...a) { const line = new Date().toISOString() + ' ' + a.join(' '); console.log(line); logBuf.push(line); if (logBuf.length > 100) logBuf.shift(); }
function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    return p[0]===10 || p[0]===127 || (p[0]===172 && p[1]>=16 && p[1]<=31) || (p[0]===192 && p[1]===168) || (p[0]===169 && p[1]===254) || p[0]===0;
  }
  const s = ip.toLowerCase();
  return s === '::1' || s.startsWith('fd') || s.startsWith('fe80');
}
function encodeFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) header = Buffer.from([0x80 | opcode, len]);
  else if (len < 65536) { header = Buffer.alloc(4); header[0]=0x80|opcode; header[1]=126; header.writeUInt16BE(len,2); }
  else { header = Buffer.alloc(10); header[0]=0x80|opcode; header[1]=127; header.writeBigUInt64BE(BigInt(len),2); }
  return Buffer.concat([header, payload]);
}

const server = http.createServer((req, res) => {
  if (req.url === '/' + SECRET + '/__stats') {
    roll();
    const perIp = {}; connByIp.forEach((v, k) => perIp[k] = v);
    const body = JSON.stringify({ ok: true, uptimeSec: Math.floor((Date.now() - startedAt) / 1000), dayStart: new Date(dayStart).toISOString(), dayBytes, dayLimit: DAILY_LIMIT, monthKey, monthBytes, monthLimit: MONTHLY_LIMIT, monthAlertAt: 4 * 1024 * 1024 * 1024, connsByIp: perIp, recentLog: logBuf.slice(-50) });
    res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(body); return;
  }
  if (req.url === '/healthz') { res.writeHead(200); res.end('ok'); return; }
  res.writeHead(404); res.end();
});
const startedAt = Date.now();

server.on('upgrade', (req, socket) => {
  // the edge proxy (Railway/Render/github.dev) appends the real client IP as the LAST XFF entry; earlier entries are client-controlled
  const xff = req.headers['x-forwarded-for'];
  const srcIp = (xff ? String(xff).split(',').pop().trim() : (req.socket.remoteAddress || '')).trim();
  if (banned(srcIp)) { try { socket.destroy(); } catch (e) {} return; }
  const m = req.url.match(/^\/([A-Za-z0-9]+)\/([A-Za-z0-9.\-]+):(\d{1,5})\/?$/);
  const close = () => { try { socket.destroy(); } catch (e) {} };
  if (!m) { log('REJECT badpath', srcIp); strike(srcIp); return close(); }
  const [, key, host, portStr] = m;
  const port = Number(portStr);
  if (key !== SECRET) { log('REJECT badkey', srcIp, 'target=' + host + ':' + port); strike(srcIp); return close(); }
  if (port === 25 || port === 0 || port > 65535) { log('REJECT badport', srcIp, 'target=' + host + ':' + port); return close(); }
  roll();
  if (monthBytes > MONTHLY_LIMIT) { log('REJECT monthlylimit', srcIp, 'target=' + host + ':' + port); return close(); }
  if (dayBytes > DAILY_LIMIT) { log('REJECT dailylimit', srcIp, 'target=' + host + ':' + port); return close(); }
  const cur = connByIp.get(srcIp) || 0;
  if (cur >= MAX_CONN_PER_IP) { log('REJECT toomany', srcIp, 'target=' + host + ':' + port); return close(); }
  if (totalConns >= MAX_CONN_TOTAL) { log('REJECT totalcap', srcIp, 'target=' + host + ':' + port); return close(); }
  connByIp.set(srcIp, cur + 1);
  totalConns++;
  let counted = true;
  const release = () => { if (counted) { counted = false; totalConns = Math.max(0, totalConns - 1); connByIp.set(srcIp, Math.max(0, (connByIp.get(srcIp) || 1) - 1)); } };

  dns.lookup(host, { all: true }, (err, addrs) => {
    if (err || !addrs || !addrs.length || addrs.some(a => isPrivate(a.address))) {
      log('REJECT blockedhost', srcIp, 'target=' + host + ':' + port);
      release(); return close();
    }
    const key2 = req.headers['sec-websocket-key'];
    if (!key2) { release(); return close(); }
    const accept = crypto.createHash('sha1').update(key2 + WS_MAGIC).digest('base64');
    const upstream = net.connect(port, addrs[0].address, () => {
      socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
      log('CONNECT', srcIp, 'target=' + host + ':' + port);
      let buf = Buffer.alloc(0);
      socket.on('data', (chunk) => {
        count(chunk.length);
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const opcode = buf[0] & 0x0f;
          const masked = (buf[1] & 0x80) !== 0;
          let len = buf[1] & 0x7f; let off = 2;
          if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
          else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
          const maskLen = masked ? 4 : 0;
          if (buf.length < off + maskLen + len) return;
          let payload = buf.slice(off + maskLen, off + maskLen + len);
          if (masked) { const mask = buf.slice(off, off + 4); payload = Buffer.from(payload.map((b, i) => b ^ mask[i % 4])); }
          buf = buf.slice(off + maskLen + len);
          if (opcode === 0x8) { upstream.end(); socket.end(); return; }
          if (opcode === 0x9) { socket.write(encodeFrame(0xA, payload)); continue; }
          upstream.write(payload);
        }
      });
      upstream.on('data', (d) => { count(d.length); socket.write(encodeFrame(0x2, d)); });
      const cleanup = () => { release(); upstream.destroy(); socket.destroy(); };
      upstream.on('error', cleanup); upstream.on('close', cleanup);
      socket.on('error', cleanup); socket.on('close', cleanup);
    });
    upstream.on('error', () => { log('REJECT connectfail', srcIp, 'target=' + host + ':' + port); release(); close(); });
  });
});

server.listen(PORT, HOST, () => log('relay listening on :' + PORT + ' daily_limit=' + DAILY_LIMIT + ' monthly_limit=' + MONTHLY_LIMIT));
