const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

const root = __dirname;
const dataRoot = path.join(root, 'data');
const usersRoot = path.join(dataRoot, 'users');
const port = Number(process.env.PORT || 3000);
const sessions = new Map();
const writeQueues = new Map();

const sendJson = (response, status, value) => {
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS'
  });
  response.end(JSON.stringify(value));
};

const readJson = async (file) => JSON.parse(await fsp.readFile(file, 'utf8'));

const safeUserDirectory = (username) => {
  const normalized = String(username || '').trim().toLowerCase();
  if (!/^[a-z0-9._@-]{2,120}$/.test(normalized)) throw new Error('Invalid username.');
  return path.join(usersRoot, normalized);
};

const hashPassword = (password, salt) => new Promise((resolve, reject) => {
  crypto.scrypt(password, salt, 64, (error, derivedKey) => {
    if (error) reject(error);
    else resolve(derivedKey.toString('hex'));
  });
});

const withUserLock = async (username, operation) => {
  const previous = writeQueues.get(username) || Promise.resolve();
  let release;
  const current = new Promise((resolve) => { release = resolve; });
  const queued = previous.then(() => current);
  writeQueues.set(username, queued);
  await previous;
  try {
    return await operation();
  } finally {
    release();
    if (writeQueues.get(username) === queued) writeQueues.delete(username);
  }
};

const atomicWriteJson = async (file, value) => {
  const directory = path.dirname(file);
  await fsp.mkdir(directory, { recursive: true, mode: 0o700 });
  const temporary = `${file}.${process.pid}.${crypto.randomUUID()}.tmp`;
  await fsp.writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  await fsp.rename(temporary, file);
};

const readBody = async (request) => {
  let body = '';
  for await (const chunk of request) {
    body += chunk;
    if (body.length > 2 * 1024 * 1024) throw new Error('Request body is too large.');
  }
  return body ? JSON.parse(body) : {};
};

const createSession = (username) => {
  const token = crypto.randomBytes(32).toString('base64url');
  sessions.set(token, { username, expiresAt: Date.now() + 24 * 60 * 60 * 1000 });
  return token;
};

const authenticate = (request) => {
  const authorization = request.headers.authorization || '';
  const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (session) sessions.delete(token);
    return null;
  }
  return session.username;
};

const normalizeState = (value) => {
  if (!value || typeof value !== 'object') throw new Error('Invalid planner data.');
  return {
    days: value.days && typeof value.days === 'object' && !Array.isArray(value.days) ? value.days : {},
    goals: Array.isArray(value.goals) ? value.goals : [],
    settings: value.settings && typeof value.settings === 'object' ? value.settings : {}
  };
};

const handleApi = async (request, response, url) => {
  const method = request.method;
  const body = await readBody(request);

  if (method === 'POST' && url.pathname === '/api/register') {
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    const directory = safeUserDirectory(username);
    if (password.length < 8) throw new Error('Use a passphrase with at least 8 characters.');
    const credentialFile = path.join(directory, 'credentials.json');
    const taskFile = path.join(directory, 'tasks.json');
    await withUserLock(username, async () => {
      try {
        await fsp.access(credentialFile);
        throw new Error('An account with that username already exists.');
      } catch (error) {
        if (error.message === 'An account with that username already exists.') throw error;
      }
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = await hashPassword(password, salt);
      await atomicWriteJson(credentialFile, { version: 1, username, salt, passwordHash, createdAt: new Date().toISOString() });
      await atomicWriteJson(taskFile, { version: 1, username, updatedAt: new Date().toISOString(), state: normalizeState(body.state) });
    });
    sendJson(response, 201, { token: createSession(username), username, state: normalizeState(body.state) });
    return;
  }

  if (method === 'POST' && url.pathname === '/api/login') {
    const username = String(body.username || '').trim().toLowerCase();
    const directory = safeUserDirectory(username);
    const credentialFile = path.join(directory, 'credentials.json');
    const taskFile = path.join(directory, 'tasks.json');
    const credential = await readJson(credentialFile);
    const actual = await hashPassword(String(body.password || ''), credential.salt);
    if (!crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(credential.passwordHash, 'hex'))) {
      throw new Error('The username or passphrase is incorrect.');
    }
    const taskRecord = await readJson(taskFile);
    sendJson(response, 200, { token: createSession(username), username, state: normalizeState(taskRecord.state) });
    return;
  }

  const username = authenticate(request);
  if (!username) {
    sendJson(response, 401, { error: 'Please sign in again.' });
    return;
  }

  if (method === 'GET' && url.pathname === '/api/state') {
    const taskFile = path.join(safeUserDirectory(username), 'tasks.json');
    const taskRecord = await readJson(taskFile);
    sendJson(response, 200, { state: normalizeState(taskRecord.state) });
    return;
  }

  if (method === 'PUT' && url.pathname === '/api/state') {
    await withUserLock(username, async () => {
      const taskFile = path.join(safeUserDirectory(username), 'tasks.json');
      await atomicWriteJson(taskFile, { version: 1, username, updatedAt: new Date().toISOString(), state: normalizeState(body.state) });
    });
    sendJson(response, 200, { saved: true });
    return;
  }

  sendJson(response, 404, { error: 'Not found.' });
};

const server = http.createServer(async (request, response) => {
  try {
    const url = new URL(request.url, `http://${request.headers.host}`);
    if (request.method === 'OPTIONS') {
      response.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS'
      });
      response.end();
      return;
    }
    if (url.pathname.startsWith('/api/')) {
      await handleApi(request, response, url);
      return;
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      response.writeHead(405);
      response.end();
      return;
    }
    if (url.pathname !== '/' && url.pathname !== '/index.html') {
      response.writeHead(404);
      response.end('Not found');
      return;
    }
    const html = await fsp.readFile(path.join(root, 'index.html'));
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    response.end(request.method === 'HEAD' ? undefined : html);
  } catch (error) {
    const status = error.code === 'ENOENT' ? 404 : 400;
    sendJson(response, status, { error: error.message || 'Request failed.' });
  }
});

server.listen(port, '127.0.0.1', () => {
  console.log(`Daywell running at http://localhost:${port}`);
});
