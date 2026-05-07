const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const crypto = require('crypto');

const PORT = 3000;
const UPLOADS_DIR = path.join(__dirname, 'uploads');
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');

[UPLOADS_DIR, DATA_DIR].forEach(d => { if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); });
if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, '[]');
if (!fs.existsSync(SESSIONS_FILE)) fs.writeFileSync(SESSIONS_FILE, '{}');

const readJSON = f => JSON.parse(fs.readFileSync(f, 'utf8'));
const writeJSON = (f, d) => fs.writeFileSync(f, JSON.stringify(d, null, 2));
const hash = p => crypto.createHash('sha256').update(p + 'salimae_salt_2024').digest('hex');
const genToken = () => crypto.randomBytes(32).toString('hex');

function parseBody(req) {
  return new Promise((res, rej) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => res(Buffer.concat(chunks)));
    req.on('error', rej);
  });
}

function parseMultipart(buffer, boundary) {
  const parts = [];
  const sep = Buffer.from('--' + boundary);
  let pos = 0;
  while (pos < buffer.length) {
    const si = buffer.indexOf(sep, pos);
    if (si === -1) break;
    const hs = si + sep.length + 2;
    const he = buffer.indexOf(Buffer.from('\r\n\r\n'), hs);
    if (he === -1) break;
    const headers = buffer.slice(hs, he).toString();
    const ds = he + 4;
    const next = buffer.indexOf(sep, ds);
    const de = next === -1 ? buffer.length : next - 2;
    const nameM = headers.match(/name="([^"]+)"/);
    const fileM = headers.match(/filename="([^"]+)"/);
    const ctM = headers.match(/Content-Type:\s*(.+)/i);
    parts.push({
      name: nameM ? nameM[1] : null,
      filename: fileM ? fileM[1] : null,
      contentType: ctM ? ctM[1].trim() : 'application/octet-stream',
      data: buffer.slice(ds, de)
    });
    pos = next === -1 ? buffer.length : next;
  }
  return parts;
}

function cors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
}

function jsonRes(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
}

function getSession(req) {
  const auth = req.headers['authorization'] || '';
  const token = auth.replace('Bearer ', '').trim();
  if (!token) return null;
  const sessions = readJSON(SESSIONS_FILE);
  return sessions[token] || null;
}

const server = http.createServer(async (req, res) => {
  cors(res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  const { pathname } = url.parse(req.url);

  if (req.method === 'GET' && pathname === '/') {
    const html = fs.readFileSync(path.join(__dirname, 'index.html'));
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(html);
  }

  if (req.method === 'POST' && pathname === '/api/signup') {
    try {
      const body = JSON.parse((await parseBody(req)).toString());
      const { username, email, password, fullname } = body;
      if (!username || !password || !email) return jsonRes(res, 400, { error: 'All fields are required.' });
      if (password.length < 6) return jsonRes(res, 400, { error: 'Password must be at least 6 characters.' });
      if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return jsonRes(res, 400, { error: 'Username: 3-20 chars, letters/numbers/underscore only.' });
      const users = readJSON(USERS_FILE);
      if (users.find(u => u.username === username)) return jsonRes(res, 409, { error: 'Username already taken.' });
      if (users.find(u => u.email === email)) return jsonRes(res, 409, { error: 'Email already registered.' });
      users.push({ id: genToken().slice(0,16), username, email, fullname: fullname || username, password: hash(password), createdAt: new Date().toISOString() });
      writeJSON(USERS_FILE, users);
      return jsonRes(res, 201, { success: true });
    } catch (e) { return jsonRes(res, 500, { error: 'Server error.' }); }
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    try {
      const { username, password } = JSON.parse((await parseBody(req)).toString());
      const users = readJSON(USERS_FILE);
      const user = users.find(u => u.username === username && u.password === hash(password));
      if (!user) return jsonRes(res, 401, { error: 'Invalid username or password.' });
      const token = genToken();
      const sessions = readJSON(SESSIONS_FILE);
      sessions[token] = { userId: user.id, username: user.username, fullname: user.fullname };
      writeJSON(SESSIONS_FILE, sessions);
      return jsonRes(res, 200, { token, username: user.username, fullname: user.fullname });
    } catch (e) { return jsonRes(res, 500, { error: 'Server error.' }); }
  }

  if (req.method === 'POST' && pathname === '/api/upload') {
    const session = getSession(req);
    if (!session) return jsonRes(res, 401, { error: 'Unauthorized. Please login.' });
    try {
      const ct = req.headers['content-type'] || '';
      const bm = ct.match(/boundary=(.+)/);
      if (!bm) return jsonRes(res, 400, { error: 'Invalid request.' });
      const buf = await parseBody(req);
      const parts = parseMultipart(buf, bm[1]);
      const filePart = parts.find(p => p.filename);
      if (!filePart) return jsonRes(res, 400, { error: 'No file found.' });
      const safeName = Date.now() + '_' + filePart.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
      fs.writeFileSync(path.join(UPLOADS_DIR, safeName), filePart.data);
      const logFile = path.join(DATA_DIR, 'uploads.json');
      const log = fs.existsSync(logFile) ? readJSON(logFile) : [];
      log.unshift({ id: genToken().slice(0,12), originalName: filePart.filename, savedName: safeName, size: filePart.data.length, type: filePart.contentType, uploadedBy: session.username, uploadedAt: new Date().toISOString() });
      writeJSON(logFile, log);
      return jsonRes(res, 200, { success: true, originalName: filePart.filename, size: filePart.data.length });
    } catch (e) { return jsonRes(res, 500, { error: 'Upload failed.' }); }
  }

  if (req.method === 'GET' && pathname === '/api/files') {
    const session = getSession(req);
    if (!session) return jsonRes(res, 401, { error: 'Unauthorized.' });
    const logFile = path.join(DATA_DIR, 'uploads.json');
    const files = fs.existsSync(logFile) ? readJSON(logFile) : [];
    return jsonRes(res, 200, files);
  }

  res.writeHead(404); res.end('Not found');
});

server.listen(PORT, () => {
  console.log('\n  ╔══════════════════════════════════════╗');
  console.log('  ║      ✦  SALIMAE FILE SERVER  ✦       ║');
  console.log(`  ║   http://localhost:${PORT}              ║`);
  console.log('  ║   Files saved  →  ./uploads/         ║');
  console.log('  ║   Users saved  →  ./data/users.json  ║');
  console.log('  ╚══════════════════════════════════════╝\n');
});
