const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = __dirname;
const dataDir = path.join(root, 'data');
const storeFile = path.join(dataDir, 'store.json');
const port = Number(process.env.PORT || 8741);
const sessionTtl = 24 * 60 * 60 * 1000;

if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg'
};

function freshStore() {
  return { users: [], students: [], sessions: [], audit: [], sessionsApprovals: [], setupComplete: false };
}

function readStore() {
  try {
    return fs.existsSync(storeFile) ? { ...freshStore(), ...JSON.parse(fs.readFileSync(storeFile, 'utf8')) } : freshStore();
  } catch {
    throw new Error('Data store could not be read');
  }
}

let store = readStore();

function writeStore() {
  const temp = storeFile + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(temp, storeFile);
}

function uid(prefix) {
  return prefix + '_' + crypto.randomBytes(12).toString('hex');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function verifyPassword(password, user) {
  if (!user.passwordSalt || !user.passwordHash) return false;
  const hash = crypto.scryptSync(password, user.passwordSalt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(user.passwordHash, 'hex'));
}

function cleanText(value, max = 200) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

function emailKey(value) {
  return cleanText(value, 254).toLowerCase();
}

function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 1_000_000) {
        reject(new Error('Request is too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!body) return resolve({});
      try { resolve(JSON.parse(body)); } catch { reject(new Error('Invalid JSON')); }
    });
  });
}

function audit(user, action, details = '') {
  store.audit.unshift({
    id: uid('audit'),
    at: new Date().toISOString(),
    actorId: user?.id || null,
    actorEmail: user?.email || '',
    action,
    details: cleanText(details, 1000)
  });
  store.audit = store.audit.slice(0, 5000);
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const [rawName, ...rawValue] = part.trim().split('=');
    if (rawName) out[rawName] = decodeURIComponent(rawValue.join('='));
  }
  return out;
}

function sessionFrom(req) {
  const token = parseCookies(req).rifle_session;
  if (!token) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const now = Date.now();
  let found = null;
  for (const user of store.users) {
    if (user.sessionHash === tokenHash && user.sessionExpiresAt && new Date(user.sessionExpiresAt).getTime() > now) {
      found = user;
      break;
    }
  }
  return found;
}

function setSession(res, user) {
  const token = crypto.randomBytes(32).toString('base64url');
  user.sessionHash = crypto.createHash('sha256').update(token).digest('hex');
  user.sessionExpiresAt = new Date(Date.now() + sessionTtl).toISOString();
  res.setHeader('Set-Cookie', `rifle_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(sessionTtl / 1000)}`);
}

function clearSession(res, user) {
  if (user) {
    delete user.sessionHash;
    delete user.sessionExpiresAt;
  }
  res.setHeader('Set-Cookie', 'rifle_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
}

function publicUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    status: user.status,
    phone: user.phone || '',
    club: user.club || '',
    guardianName: user.guardianName || '',
    requestedStudentName: user.requestedStudentName || '',
    createdAt: user.createdAt || '',
    studentId: user.studentId || null,
    parentStudentIds: user.parentStudentIds || []
  };
}

function requireUser(req, res, allowedRoles) {
  const user = sessionFrom(req);
  if (!user) {
    send(res, 401, { error: 'Please sign in' });
    return null;
  }
  if (user.status !== 'approved') {
    send(res, 403, { error: 'Your account is pending administrator approval' });
    return null;
  }
  if (allowedRoles && !allowedRoles.includes(user.role)) {
    send(res, 403, { error: 'You do not have permission for this action' });
    return null;
  }
  return user;
}

function findUser(id) {
  return store.users.find(user => user.id === id);
}

function findStudent(id) {
  return store.students.find(student => student.id === id);
}

function canCoachStudent(coach, studentId) {
  if (!coach || !studentId) return false;
  if (coach.role === 'admin') return true;
  if (coach.role !== 'coach') return false;
  const student = findStudent(studentId);
  return !!student && (!student.coachId || student.coachId === coach.id);
}

function canParentView(parent, studentId) {
  return parent?.role === 'admin' || (parent?.role === 'parent' && (parent.parentStudentIds || []).includes(studentId));
}

function safeStaticPath(urlPath) {
  const decoded = decodeURIComponent(urlPath.split('?')[0]);
  if (decoded === '/' || decoded === '') return path.join(root, 'index.html');
  const file = path.resolve(root, '.' + decoded);
  if (file !== root && !file.startsWith(root + path.sep)) return null;
  return file;
}

async function handleApi(req, res, url) {
  const method = req.method;
  const pathname = url.pathname;

  if (method === 'GET' && pathname === '/api/setup/status') {
    return send(res, 200, { needsSetup: store.users.length === 0 });
  }

  if (method === 'POST' && pathname === '/api/setup/admin') {
    if (store.users.length > 0) return send(res, 409, { error: 'Initial administrator setup is already complete' });
    const body = await readJson(req);
    if (store.users.length > 0) return send(res, 409, { error: 'Initial administrator setup is already complete' });
    const email = emailKey(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const name = cleanText(body.name, 120);
    if (!email.includes('@') || password.length < 10 || name.length < 2) {
      return send(res, 400, { error: 'Enter a name, valid email, and password of at least 10 characters' });
    }
    const credentials = hashPassword(password);
    const admin = {
      id: uid('user'), email, name, role: 'admin', status: 'approved',
      passwordSalt: credentials.salt, passwordHash: credentials.hash,
      phone: cleanText(body.phone), club: cleanText(body.club),
      createdAt: new Date().toISOString()
    };
    store.users.push(admin);
    store.setupComplete = true;
    audit(admin, 'Initial administrator setup', `Created ${email}`);
    writeStore();
    setSession(res, admin);
    return send(res, 201, { user: publicUser(admin) });
  }

  if (method === 'POST' && pathname === '/api/auth/signup') {
    const body = await readJson(req);
    const email = emailKey(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const name = cleanText(body.name, 120);
    const role = ['trainee', 'parent', 'coach'].includes(body.role) ? body.role : '';
    if (!email.includes('@') || password.length < 8 || name.length < 2 || !role) {
      return send(res, 400, { error: 'Enter a name, valid email, password of at least 8 characters, and account type' });
    }
    if (store.users.some(user => user.email === email)) return send(res, 409, { error: 'An account with this email already exists' });
    const credentials = hashPassword(password);
    const user = {
      id: uid('user'), email, name, role, status: 'pending',
      passwordSalt: credentials.salt, passwordHash: credentials.hash,
      phone: cleanText(body.phone), club: cleanText(body.club),
      guardianName: cleanText(body.guardianName),
      requestedStudentName: cleanText(body.requestedStudentName),
      studentId: null, parentStudentIds: [],
      createdAt: new Date().toISOString()
    };
    store.users.push(user);
    audit(user, 'Signup submitted', `${name} (${role}) requested approval`);
    writeStore();
    return send(res, 201, { pending: true, message: 'Account created. It will become available after administrator approval.' });
  }

  if (method === 'POST' && pathname === '/api/auth/signin') {
    const body = await readJson(req);
    const email = emailKey(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const user = store.users.find(item => item.email === email);
    if (!user || !verifyPassword(password, user)) return send(res, 401, { error: 'Incorrect email or password' });
    if (user.status === 'rejected') return send(res, 403, { error: 'This account was not approved' });
    if (user.status !== 'approved') return send(res, 403, { error: 'Your account is awaiting administrator approval' });
    setSession(res, user);
    audit(user, 'Signed in');
    writeStore();
    return send(res, 200, { user: publicUser(user) });
  }

  if (method === 'POST' && pathname === '/api/auth/signout') {
    const user = sessionFrom(req);
    if (user) audit(user, 'Signed out');
    clearSession(res, user);
    writeStore();
    return send(res, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/me') {
    const user = sessionFrom(req);
    if (!user) return send(res, 200, { user: null });
    return send(res, 200, { user: publicUser(user) });
  }

  if (method === 'GET' && pathname === '/api/admin/users') {
    const admin = requireUser(req, res, ['admin']);
    if (!admin) return;
    return send(res, 200, { users: store.users.map(publicUser), students: store.students });
  }

  if (method === 'PATCH' && /^\/api\/admin\/users\/[^/]+$/.test(pathname)) {
    const admin = requireUser(req, res, ['admin']);
    if (!admin) return;
    const id = pathname.split('/').pop();
    const user = findUser(id);
    if (!user) return send(res, 404, { error: 'User not found' });
    const body = await readJson(req);
    if (body.status && ['approved', 'rejected', 'pending'].includes(body.status)) user.status = body.status;
    if (body.role && ['trainee', 'parent', 'coach', 'admin'].includes(body.role)) user.role = body.role;
    if (body.name !== undefined) user.name = cleanText(body.name, 120);
    if (body.phone !== undefined) user.phone = cleanText(body.phone, 50);
    if (body.club !== undefined) user.club = cleanText(body.club, 120);
    if (body.studentId !== undefined) {
      const studentId = cleanText(body.studentId) || null;
      if (studentId && !findStudent(studentId)) return send(res, 400, { error: 'Student assignment does not exist' });
      user.studentId = studentId;
    }
    if (Array.isArray(body.parentStudentIds)) {
      user.parentStudentIds = [...new Set(body.parentStudentIds.map(id => cleanText(id)).filter(id => findStudent(id)))];
    }
    audit(admin, 'Updated user', `${user.email}: status=${user.status}, role=${user.role}`);
    writeStore();
    return send(res, 200, { user: publicUser(user) });
  }

  if (method === 'GET' && pathname === '/api/coach/students') {
    const coach = requireUser(req, res, ['coach', 'admin']);
    if (!coach) return;
    const students = store.students.filter(student => coach.role === 'admin' || student.coachId === coach.id);
    return send(res, 200, { students });
  }

  if (method === 'POST' && pathname === '/api/coach/students') {
    const coach = requireUser(req, res, ['coach', 'admin']);
    if (!coach) return;
    const body = await readJson(req);
    const name = cleanText(body.name, 120);
    if (name.length < 2) return send(res, 400, { error: 'Student name is required' });
    const student = {
      id: uid('student'), name, level: cleanText(body.level, 40) || 'Intermediate',
      email: emailKey(body.email), phone: cleanText(body.phone),
      coachId: coach.role === 'coach' ? coach.id : cleanText(body.coachId) || coach.id,
      assessment: body.assessment && typeof body.assessment === 'object' ? body.assessment : {},
      approvedPlan: body.approvedPlan && typeof body.approvedPlan === 'object' ? body.approvedPlan : {},
      attendance: body.attendance && typeof body.attendance === 'object' ? body.attendance : {},
      reports: body.reports && typeof body.reports === 'object' ? body.reports : {},
      createdAt: new Date().toISOString()
    };
    store.students.push(student);
    audit(coach, 'Added student', `${student.name} (${student.id})`);
    writeStore();
    return send(res, 201, { student });
  }

  if (method === 'PATCH' && /^\/api\/coach\/students\/[^/]+$/.test(pathname)) {
    const coach = requireUser(req, res, ['coach', 'admin']);
    if (!coach) return;
    const id = pathname.split('/').pop();
    if (!canCoachStudent(coach, id)) return send(res, 403, { error: 'You cannot manage this student' });
    const student = findStudent(id);
    const body = await readJson(req);
    if (body.name !== undefined) student.name = cleanText(body.name, 120);
    if (body.level !== undefined) student.level = cleanText(body.level, 40);
    if (body.assessment && typeof body.assessment === 'object') student.assessment = body.assessment;
    if (body.approvedPlan && typeof body.approvedPlan === 'object') {
      student.approvedPlan = body.approvedPlan;
      student.approvedPlan.approvedAt = new Date().toISOString();
      student.approvedPlan.approvedBy = coach.id;
    }
    if (body.attendance && typeof body.attendance === 'object') student.attendance = { ...student.attendance, ...body.attendance };
    if (body.reports && typeof body.reports === 'object') student.reports = { ...student.reports, ...body.reports };
    audit(coach, 'Updated student', `${student.name} (${student.id})`);
    writeStore();
    return send(res, 200, { student });
  }

  if (method === 'GET' && /^\/api\/trainee\/students\/[^/]+$/.test(pathname)) {
    const trainee = requireUser(req, res, ['trainee', 'admin']);
    if (!trainee) return;
    const id = pathname.split('/').pop();
    if (trainee.role !== 'admin' && trainee.studentId !== id) return send(res, 403, { error: 'This student is not assigned to your account' });
    const student = findStudent(id);
    if (!student) return send(res, 404, { error: 'Student not found' });
    return send(res, 200, {
      student: {
        id: student.id, name: student.name, level: student.level,
        approvedPlan: student.approvedPlan || {},
        attendance: student.attendance || {}
      }
    });
  }

  if (method === 'GET' && /^\/api\/parent\/reports\/[^/]+$/.test(pathname)) {
    const parent = requireUser(req, res, ['parent', 'admin']);
    if (!parent) return;
    const id = pathname.split('/').pop();
    if (!canParentView(parent, id)) return send(res, 403, { error: 'This report is not linked to your account' });
    const student = findStudent(id);
    if (!student) return send(res, 404, { error: 'Student not found' });
    return send(res, 200, {
      student: { id: student.id, name: student.name, level: student.level },
      assessment: student.assessment || {},
      approvedPlan: student.approvedPlan || {},
      attendance: student.attendance || {},
      reports: student.reports || {}
    });
  }

  if (method === 'GET' && pathname === '/api/admin/audit') {
    const admin = requireUser(req, res, ['admin']);
    if (!admin) return;
    return send(res, 200, { audit: store.audit });
  }

  return send(res, 404, { error: 'API route not found' });
}

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, `http://${req.headers.host || 'localhost'}`); }
  catch { res.writeHead(400); return res.end('Bad Request'); }

  if (url.pathname.startsWith('/api/')) {
    try { await handleApi(req, res, url); }
    catch (error) {
      console.error(error);
      send(res, 500, { error: error.message === 'Request is too large' ? error.message : 'Server error' });
    }
    return;
  }

  let file;
  try { file = safeStaticPath(url.pathname); }
  catch { res.writeHead(400); return res.end('Bad Request'); }
  if (!file) { res.writeHead(403); return res.end('Forbidden'); }
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Not Found');
  }
  const ext = path.extname(file).toLowerCase();
  res.setHeader('Content-Type', types[ext] || 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.end(fs.readFileSync(file));
});

server.listen(port, () => {
  console.log(`LISTENING http://localhost:${port}/ root=${root}`);
});
