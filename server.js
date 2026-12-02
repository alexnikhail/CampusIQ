require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || 'DEV_ONLY_CHANGE_THIS_SECRET';
const MAX_UPLOAD_MB = Number(process.env.MAX_UPLOAD_MB || 10);
const root = __dirname;
const db = new Database(path.join(root, 'campusiq.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
const uploadDir = path.join(root, 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.' })
});
app.use('/api', limiter);

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = [
      'application/pdf','text/plain','text/csv',
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      'application/msword',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      'application/vnd.ms-excel'
    ];
    cb(null, allowed.includes(file.mimetype));
  }
});

function now() { return new Date().toISOString(); }
function clean(v, max = 500) { return String(v ?? '').trim().slice(0, max); }
function int(v) { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : null; }
function dateOk(v) { return /^\d{4}-\d{2}-\d{2}$/.test(String(v || '')); }
function sendError(res, status, error) { return res.status(status).json({ error }); }

// Existing databases are upgraded in place. Fresh installs use the same schema.
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('faculty','student','admin')),
  display_name TEXT NOT NULL DEFAULT '',
  student_id INTEGER
);
CREATE TABLE IF NOT EXISTS students (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reg_no TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  program TEXT NOT NULL,
  semester INTEGER NOT NULL,
  email TEXT NOT NULL,
  phone TEXT DEFAULT '',
  section TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Active'
);
CREATE TABLE IF NOT EXISTS attendance (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id INTEGER NOT NULL,
  subject TEXT NOT NULL,
  date TEXT NOT NULL,
  present INTEGER NOT NULL CHECK(present IN (0,1)),
  source TEXT NOT NULL DEFAULT 'faculty',
  marked_by INTEGER,
  UNIQUE(student_id, subject, date),
  FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE,
  FOREIGN KEY(marked_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS marks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id INTEGER NOT NULL,
  course_code TEXT NOT NULL,
  course_name TEXT NOT NULL,
  assessment TEXT NOT NULL,
  marks REAL NOT NULL,
  max_marks REAL NOT NULL,
  FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS clubs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  faculty_coordinator TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS club_members (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  club_id INTEGER NOT NULL,
  student_id INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'Member',
  joined_at TEXT NOT NULL,
  UNIQUE(club_id, student_id),
  FOREIGN KEY(club_id) REFERENCES clubs(id) ON DELETE CASCADE,
  FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS extracurriculars (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id INTEGER NOT NULL,
  activity TEXT NOT NULL,
  achievement TEXT DEFAULT '',
  date TEXT NOT NULL,
  FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS leave_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id INTEGER NOT NULL,
  from_date TEXT NOT NULL,
  to_date TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Approved','Rejected')),
  faculty_note TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  reviewed_at TEXT,
  FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS courses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  semester INTEGER NOT NULL,
  credits INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS course_outcomes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  course_id INTEGER NOT NULL,
  code TEXT NOT NULL,
  statement TEXT NOT NULL,
  FOREIGN KEY(course_id) REFERENCES courses(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS co_attainment (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  outcome_id INTEGER NOT NULL,
  attainment REAL NOT NULL,
  academic_year TEXT NOT NULL,
  FOREIGN KEY(outcome_id) REFERENCES course_outcomes(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  original_name TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  extracted_text TEXT DEFAULT '',
  ai_summary TEXT DEFAULT '',
  category TEXT DEFAULT 'General',
  uploaded_by INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(uploaded_by) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  action TEXT NOT NULL,
  entity TEXT NOT NULL,
  entity_id INTEGER,
  metadata TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT DEFAULT '',
  event_date TEXT NOT NULL,
  start_time TEXT NOT NULL,
  end_time TEXT NOT NULL,
  venue TEXT DEFAULT '',
  club_id INTEGER NOT NULL,
  created_by INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(club_id) REFERENCES clubs(id) ON DELETE RESTRICT,
  FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS meetings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  meeting_date TEXT NOT NULL,
  start_time TEXT NOT NULL,
  end_time TEXT NOT NULL,
  venue TEXT DEFAULT '',
  notes TEXT DEFAULT '',
  created_by INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_attendance_student ON attendance(student_id);
CREATE INDEX IF NOT EXISTS idx_marks_student ON marks(student_id);
CREATE INDEX IF NOT EXISTS idx_club_members_student ON club_members(student_id);
CREATE INDEX IF NOT EXISTS idx_leaves_student ON leave_requests(student_id);
CREATE INDEX IF NOT EXISTS idx_events_date ON events(event_date);
`);

// Upgrade old DBs that were created before display_name was made required.
try { db.prepare("UPDATE users SET display_name=username WHERE display_name IS NULL OR display_name='' ").run(); } catch {}

function seed() {
  if (db.prepare('SELECT COUNT(*) c FROM students').get().c === 0) {
    const ins = db.prepare('INSERT INTO students(reg_no,name,program,semester,email,phone,section) VALUES(?,?,?,?,?,?,?)');
    [
      ['EC23A001','Aarav Sharma','B.Tech Electronics & Communication',6,'aarav@example.edu','9000000001','A'],
      ['EC23A002','Ananya Rao','B.Tech Electronics & Communication',6,'ananya@example.edu','9000000002','A'],
      ['EC23A003','Rohan Menon','B.Tech Electronics & Communication',6,'rohan@example.edu','9000000003','A'],
      ['EC23A004','Diya Nair','B.Tech Electronics & Communication',6,'diya@example.edu','9000000004','A'],
      ['EC23A005','Kabir Singh','B.Tech Electronics & Communication',6,'kabir@example.edu','9000000005','A'],
      ['EC23A006','Meera Iyer','B.Tech Electronics & Communication',6,'meera@example.edu','9000000006','A'],
      ['EC23A007','Aditya Das','B.Tech Electronics & Communication',6,'aditya@example.edu','9000000007','B'],
      ['EC23A008','Ishita Joseph','B.Tech Electronics & Communication',6,'ishita@example.edu','9000000008','B']
    ].forEach(s => ins.run(...s));
  }
  if (!db.prepare("SELECT id FROM users WHERE username='faculty'").get()) {
    db.prepare('INSERT INTO users(username,password_hash,role,display_name) VALUES(?,?,?,?)')
      .run('faculty', bcrypt.hashSync('1234', 12), 'faculty', 'Faculty Demo');
  }
  const first = db.prepare('SELECT id,name FROM students ORDER BY id LIMIT 1').get();
  if (first && !db.prepare("SELECT id FROM users WHERE username='student'").get()) {
    db.prepare('INSERT INTO users(username,password_hash,role,display_name,student_id) VALUES(?,?,?,?,?)')
      .run('student', bcrypt.hashSync('1234', 12), 'student', first.name, first.id);
  }
  if (db.prepare('SELECT COUNT(*) c FROM clubs').get().c === 0) {
    const c = db.prepare('INSERT INTO clubs(name,category,description,faculty_coordinator) VALUES(?,?,?,?)');
    c.run('CASH Club','Arts & Culture','Creative arts, documentation and campus events.','Dr. Kavya');
    c.run('EmCee Club','Communication','Hosting, stage communication and public speaking.','Dr. Arjun');
    c.run('Coding Club','Technology','Programming, hackathons and technical workshops.','Dr. Neha');
    c.run('Sports Club','Sports','Inter-college and intra-college sports activities.','Dr. Vivek');
    c.run('Film Society','Media','Short films, screenings and production.','Dr. Riya');
  }
  if (db.prepare('SELECT COUNT(*) c FROM courses').get().c === 0) {
    const c = db.prepare('INSERT INTO courses(code,name,semester,credits) VALUES(?,?,?,?)');
    const a = c.run('EC601','Digital Signal Processing',6,4).lastInsertRowid;
    const b = c.run('EC602','Communication Systems',6,4).lastInsertRowid;
    const d = c.run('EC603','Embedded Systems',6,3).lastInsertRowid;
    const co = db.prepare('INSERT INTO course_outcomes(course_id,code,statement) VALUES(?,?,?)');
    const o1 = co.run(a,'CO1','Explain core discrete-time signal concepts.').lastInsertRowid;
    const o2 = co.run(a,'CO2','Apply transforms to solve signal-processing problems.').lastInsertRowid;
    const o3 = co.run(b,'CO1','Analyze basic communication-system blocks.').lastInsertRowid;
    db.prepare('INSERT INTO co_attainment(outcome_id,attainment,academic_year) VALUES(?,?,?)').run(o1,2.8,'2025-26');
    db.prepare('INSERT INTO co_attainment(outcome_id,attainment,academic_year) VALUES(?,?,?)').run(o2,2.5,'2025-26');
    db.prepare('INSERT INTO co_attainment(outcome_id,attainment,academic_year) VALUES(?,?,?)').run(o3,2.7,'2025-26');
    void d;
  }
  if (db.prepare('SELECT COUNT(*) c FROM marks').get().c === 0) {
    const ins = db.prepare('INSERT INTO marks(student_id,course_code,course_name,assessment,marks,max_marks) VALUES(?,?,?,?,?,?)');
    db.prepare('SELECT id FROM students ORDER BY id').all().forEach((s,i) => {
      ins.run(s.id,'EC601','Digital Signal Processing','CIA 1',24 + (i%5),30);
      ins.run(s.id,'EC602','Communication Systems','CIA 1',22 + (i%7),30);
    });
  }
  if (db.prepare('SELECT COUNT(*) c FROM attendance').get().c === 0) {
    const ins = db.prepare('INSERT INTO attendance(student_id,subject,date,present,source) VALUES(?,?,?,?,?)');
    db.prepare('SELECT id FROM students ORDER BY id').all().forEach((s,i) => {
      for (let d=1; d<=10; d++) ins.run(s.id,'EC601',`2026-09-${String(d).padStart(2,'0')}`, ((i+d)%6!==0 ? 1 : 0), 'faculty');
    });
  }
  if (db.prepare('SELECT COUNT(*) c FROM club_members').get().c === 0) {
    const clubs = db.prepare('SELECT id FROM clubs ORDER BY id').all();
    const studs = db.prepare('SELECT id FROM students ORDER BY id').all();
    const ins = db.prepare('INSERT INTO club_members(club_id,student_id,role,joined_at) VALUES(?,?,?,?)');
    ins.run(clubs[0].id,studs[0].id,'Documentation','2026-01-15');
    ins.run(clubs[1].id,studs[0].id,'Member','2026-01-15');
    ins.run(clubs[2].id,studs[1].id,'Member','2026-01-15');
    ins.run(clubs[4].id,studs[1].id,'Member','2026-01-15');
    ins.run(clubs[3].id,studs[2].id,'Member','2026-01-15');
  }
}
seed();

function audit(userId, action, entity, entityId = null, metadata = {}) {
  db.prepare('INSERT INTO audit_log(user_id,action,entity,entity_id,metadata,created_at) VALUES(?,?,?,?,?,?)')
    .run(userId || null, action, entity, entityId, JSON.stringify(metadata), now());
}
function sign(user) {
  return jwt.sign({ id:user.id, username:user.username, role:user.role, student_id:user.student_id || null }, JWT_SECRET, { expiresIn:'8h' });
}
function auth(req,res,next) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ')) return sendError(res,401,'Authentication required');
  try { req.user = jwt.verify(h.slice(7), JWT_SECRET); next(); }
  catch { return sendError(res,401,'Session expired or invalid'); }
}
function facultyOnly(req,res,next) {
  if (!['faculty','admin'].includes(req.user.role)) return sendError(res,403,'Faculty access required');
  next();
}
function ownStudent(req,res,next) {
  if (req.user.role !== 'student') return next();
  if (!req.user.student_id || req.user.student_id !== int(req.params.id)) return sendError(res,403,'Students can only access their own records');
  next();
}

app.post('/api/auth/login', (req,res) => {
  const username = clean(req.body.username,80);
  const password = String(req.body.password || '');
  if (!username || !password) return sendError(res,400,'Username and password are required');
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!user || !bcrypt.compareSync(password,user.password_hash)) return sendError(res,401,'Invalid credentials');
  audit(user.id,'LOGIN','user',user.id);
  res.json({ token:sign(user), user:{id:user.id,username:user.username,role:user.role,display_name:user.display_name,student_id:user.student_id} });
});
app.get('/api/me', auth, (req,res) => {
  const user = db.prepare('SELECT id,username,role,display_name,student_id FROM users WHERE id=?').get(req.user.id);
  if (!user) return sendError(res,401,'User no longer exists');
  res.json(user);
});

function studentStats(studentId) {
  const attendance = db.prepare('SELECT ROUND(COALESCE(100.0*SUM(present)/NULLIF(COUNT(*),0),0),1) pct FROM attendance WHERE student_id=?').get(studentId)?.pct ?? 0;
  const clubs = db.prepare('SELECT COUNT(*) c FROM club_members WHERE student_id=?').get(studentId).c;
  const leaves = db.prepare("SELECT COUNT(*) c FROM leave_requests WHERE student_id=? AND status='Pending'").get(studentId).c;
  const marks = db.prepare('SELECT COUNT(*) c FROM marks WHERE student_id=?').get(studentId).c;
  return { attendance, clubs, pendingLeaves:leaves, marks };
}
app.get('/api/dashboard', auth, (req,res) => {
  if (req.user.role === 'student') {
    return res.json({ role:'student', ...studentStats(req.user.student_id) });
  }
  const studentCount = db.prepare('SELECT COUNT(*) c FROM students').get().c;
  const clubCount = db.prepare('SELECT COUNT(*) c FROM clubs').get().c;
  const pendingLeaves = db.prepare("SELECT COUNT(*) c FROM leave_requests WHERE status='Pending'").get().c;
  const lowAttendance = db.prepare(`SELECT COUNT(*) c FROM (SELECT student_id,100.0*SUM(present)/COUNT(*) pct FROM attendance GROUP BY student_id HAVING pct < 75)`).get().c;
  const docs = db.prepare('SELECT COUNT(*) c FROM documents').get().c;
  const outcomes = db.prepare('SELECT COUNT(*) c FROM course_outcomes').get().c;
  const events = db.prepare('SELECT COUNT(*) c FROM events').get().c;
  res.json({role:'faculty',studentCount,clubCount,pendingLeaves,lowAttendance,docs,outcomes,events});
});

function profile(id, privateForStudent = false) {
  const s = db.prepare('SELECT * FROM students WHERE id=?').get(id);
  if (!s) return null;
  const attendance = db.prepare('SELECT subject,SUM(present) present,COUNT(*) total,ROUND(100.0*SUM(present)/COUNT(*),1) pct FROM attendance WHERE student_id=? GROUP BY subject ORDER BY subject').all(id);
  const marks = db.prepare('SELECT id,course_code,course_name,assessment,marks,max_marks FROM marks WHERE student_id=? ORDER BY course_code,id').all(id);
  const clubs = db.prepare('SELECT c.id,c.name,c.category,cm.role,cm.joined_at FROM club_members cm JOIN clubs c ON c.id=cm.club_id WHERE cm.student_id=? ORDER BY c.name').all(id);
  const extracurriculars = db.prepare('SELECT id,activity,achievement,date FROM extracurriculars WHERE student_id=? ORDER BY date DESC').all(id);
  const leaves = db.prepare('SELECT id,from_date,to_date,reason,status,faculty_note,created_at,reviewed_at FROM leave_requests WHERE student_id=? ORDER BY created_at DESC').all(id);
  const overallAttendance = db.prepare('SELECT ROUND(COALESCE(100.0*SUM(present)/NULLIF(COUNT(*),0),0),1) pct FROM attendance WHERE student_id=?').get(id)?.pct ?? 0;
  if (privateForStudent) return { ...s, overallAttendance, attendance, marks, clubs, extracurriculars, leaves };
  return { ...s, overallAttendance, attendance, marks, clubs, extracurriculars, leaves };
}

app.get('/api/students', auth, facultyOnly, (req,res) => {
  const q = `%${clean(req.query.q,100)}%`;
  const rows = db.prepare(`SELECT s.*,ROUND(COALESCE(100.0*SUM(a.present)/NULLIF(COUNT(a.id),0),0),1) attendance FROM students s LEFT JOIN attendance a ON a.student_id=s.id WHERE s.name LIKE ? OR s.reg_no LIKE ? OR s.email LIKE ? GROUP BY s.id ORDER BY s.name`).all(q,q,q);
  res.json(rows);
});
app.get('/api/students/:id', auth, ownStudent, (req,res) => {
  const id = int(req.params.id);
  if (!id) return sendError(res,400,'Invalid student id');
  const data = profile(id, req.user.role === 'student');
  if (!data) return sendError(res,404,'Student not found');
  res.json(data);
});
app.post('/api/students', auth, facultyOnly, (req,res) => {
  const reg=clean(req.body.reg_no,50), name=clean(req.body.name,120), program=clean(req.body.program,160), semester=int(req.body.semester), email=clean(req.body.email,160), phone=clean(req.body.phone,30), section=clean(req.body.section,20);
  if (!reg||!name||!program||!semester||!email) return sendError(res,400,'Reg no, name, program, semester and email are required');
  try { const r=db.prepare('INSERT INTO students(reg_no,name,program,semester,email,phone,section) VALUES(?,?,?,?,?,?,?)').run(reg,name,program,semester,email,phone,section); audit(req.user.id,'CREATE','student',r.lastInsertRowid); res.json({ok:true,id:r.lastInsertRowid}); }
  catch { return sendError(res,409,'Register number already exists'); }
});
app.put('/api/students/:id', auth, facultyOnly, (req,res) => {
  const id=int(req.params.id); if(!id) return sendError(res,400,'Invalid student id');
  const s=db.prepare('SELECT id FROM students WHERE id=?').get(id); if(!s) return sendError(res,404,'Student not found');
  const current=db.prepare('SELECT * FROM students WHERE id=?').get(id);
  const values=[clean(req.body.reg_no ?? current.reg_no,50),clean(req.body.name ?? current.name,120),clean(req.body.program ?? current.program,160),int(req.body.semester ?? current.semester),clean(req.body.email ?? current.email,160),clean(req.body.phone ?? current.phone,30),clean(req.body.section ?? current.section,20),clean(req.body.status ?? current.status,30),id];
  if(!values[0]||!values[1]||!values[2]||!values[3]||!values[4]) return sendError(res,400,'Required student fields are missing');
  try { db.prepare('UPDATE students SET reg_no=?,name=?,program=?,semester=?,email=?,phone=?,section=?,status=? WHERE id=?').run(...values); db.prepare('UPDATE users SET display_name=? WHERE student_id=?').run(values[1],id); audit(req.user.id,'UPDATE','student',id); res.json({ok:true}); }
  catch { return sendError(res,409,'Could not update student; register number may already exist'); }
});
app.delete('/api/students/:id', auth, facultyOnly, (req,res) => {
  const id=int(req.params.id); if(!id) return sendError(res,400,'Invalid student id');
  const r=db.prepare('DELETE FROM students WHERE id=?').run(id); if(!r.changes) return sendError(res,404,'Student not found');
  db.prepare('DELETE FROM users WHERE student_id=?').run(id); audit(req.user.id,'DELETE','student',id); res.json({ok:true});
});

app.get('/api/me/marks', auth, (req,res) => {
  if(req.user.role!=='student') return sendError(res,403,'Student-only endpoint');
  res.json(db.prepare('SELECT id,course_code,course_name,assessment,marks,max_marks FROM marks WHERE student_id=? ORDER BY course_code,id').all(req.user.student_id));
});
app.get('/api/me/clubs', auth, (req,res) => {
  if(req.user.role!=='student') return sendError(res,403,'Student-only endpoint');
  res.json(db.prepare('SELECT c.id,c.name,c.category,c.description,cm.role,cm.joined_at FROM club_members cm JOIN clubs c ON c.id=cm.club_id WHERE cm.student_id=? ORDER BY c.name').all(req.user.student_id));
});
app.get('/api/me/attendance', auth, (req,res) => {
  if(req.user.role!=='student') return sendError(res,403,'Student-only endpoint');
  res.json(profile(req.user.student_id, true).attendance);
});

app.get('/api/attendance/alerts', auth, facultyOnly, (req,res) => {
  res.json(db.prepare('SELECT s.id,s.reg_no,s.name,ROUND(100.0*SUM(a.present)/COUNT(*),1) attendance FROM students s JOIN attendance a ON a.student_id=s.id GROUP BY s.id HAVING attendance < 75 ORDER BY attendance ASC').all());
});
function saveAttendanceItem(userId, item, subject, date, source) {
  const sid=int(item.student_id); if(!sid) throw new Error('invalid student');
  if(!db.prepare('SELECT id FROM students WHERE id=?').get(sid)) throw new Error('student not found');
  db.prepare('INSERT INTO attendance(student_id,subject,date,present,source,marked_by) VALUES(?,?,?,?,?,?) ON CONFLICT(student_id,subject,date) DO UPDATE SET present=excluded.present,source=excluded.source,marked_by=excluded.marked_by').run(sid,subject,date,item.present?1:0,source,userId);
}
app.post('/api/attendance/bulk', auth, facultyOnly, (req,res) => {
  const items=Array.isArray(req.body.items)?req.body.items.slice(0,300):[]; const subject=clean(req.body.subject,60); const date=clean(req.body.date,20);
  if(!items.length||!subject||!dateOk(date)) return sendError(res,400,'Invalid attendance session');
  try { db.transaction(()=>items.forEach(i=>saveAttendanceItem(req.user.id,i,subject,date,i.source==='voice_ai'?'voice_ai':'faculty')) )(); audit(req.user.id,'BULK_ATTENDANCE','attendance',null,{subject,date,count:items.length}); res.json({ok:true,count:items.length}); }
  catch(e) { return sendError(res,400,e.message==='student not found'?'Student not found':'Could not save attendance'); }
});
app.post('/api/attendance/check', auth, facultyOnly, (req,res) => {
  const subject=clean(req.body.subject,60), date=clean(req.body.date,20); if(!subject||!dateOk(date)) return sendError(res,400,'Subject and valid date are required');
  try { saveAttendanceItem(req.user.id,req.body,subject,date,['faculty','voice_ai','ai'].includes(req.body.source)?req.body.source:'faculty'); audit(req.user.id,'MARK_ATTENDANCE','attendance',int(req.body.student_id),{subject,date}); res.json({ok:true}); }
  catch { return sendError(res,400,'Could not save attendance'); }
});
app.post('/api/attendance/delete', auth, facultyOnly, (req,res) => {
  const id=int(req.body.id); if(!id) return sendError(res,400,'Invalid attendance id'); const r=db.prepare('DELETE FROM attendance WHERE id=?').run(id); if(!r.changes) return sendError(res,404,'Attendance record not found'); audit(req.user.id,'DELETE','attendance',id); res.json({ok:true});
});

app.get('/api/clubs', auth, (req,res) => {
  if(req.user.role==='student') return res.json(db.prepare('SELECT c.id,c.name,c.category,c.description,c.faculty_coordinator,cm.role,cm.joined_at FROM club_members cm JOIN clubs c ON c.id=cm.club_id WHERE cm.student_id=? ORDER BY c.name').all(req.user.student_id));
  res.json(db.prepare('SELECT c.*,COUNT(cm.id) members FROM clubs c LEFT JOIN club_members cm ON cm.club_id=c.id GROUP BY c.id ORDER BY c.name').all());
});
app.post('/api/clubs', auth, facultyOnly, (req,res) => {
  const name=clean(req.body.name,100),category=clean(req.body.category,80),description=clean(req.body.description,500),coord=clean(req.body.faculty_coordinator,120); if(!name||!category||!description||!coord)return sendError(res,400,'All club fields are required');
  try{const r=db.prepare('INSERT INTO clubs(name,category,description,faculty_coordinator) VALUES(?,?,?,?)').run(name,category,description,coord);audit(req.user.id,'CREATE','club',r.lastInsertRowid);res.json({ok:true,id:r.lastInsertRowid});}catch{return sendError(res,409,'Club name already exists');}
});
app.put('/api/clubs/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id); if(!id)return sendError(res,400,'Invalid club'); const c=db.prepare('SELECT * FROM clubs WHERE id=?').get(id); if(!c)return sendError(res,404,'Club not found'); try{db.prepare('UPDATE clubs SET name=?,category=?,description=?,faculty_coordinator=? WHERE id=?').run(clean(req.body.name??c.name,100),clean(req.body.category??c.category,80),clean(req.body.description??c.description,500),clean(req.body.faculty_coordinator??c.faculty_coordinator,120),id);audit(req.user.id,'UPDATE','club',id);res.json({ok:true});}catch{return sendError(res,409,'Could not update club');} });
app.delete('/api/clubs/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id); if(!id)return sendError(res,400,'Invalid club'); const r=db.prepare('DELETE FROM clubs WHERE id=?').run(id); if(!r.changes)return sendError(res,404,'Club not found');audit(req.user.id,'DELETE','club',id);res.json({ok:true}); });
app.get('/api/clubs/:id/members', auth, facultyOnly, (req,res) => { const id=int(req.params.id); if(!id)return sendError(res,400,'Invalid club'); res.json(db.prepare('SELECT s.id,s.reg_no,s.name,cm.role,cm.joined_at FROM club_members cm JOIN students s ON s.id=cm.student_id WHERE cm.club_id=? ORDER BY s.name').all(id)); });
app.post('/api/clubs/membership', auth, facultyOnly, (req,res) => { const clubId=int(req.body.club_id),studentId=int(req.body.student_id),role=clean(req.body.role||'Member',60); if(!clubId||!studentId)return sendError(res,400,'Club and student are required'); try{const r=db.prepare('INSERT INTO club_members(club_id,student_id,role,joined_at) VALUES(?,?,?,?)').run(clubId,studentId,role,now());audit(req.user.id,'CREATE','club_member',r.lastInsertRowid,{clubId,studentId});res.json({ok:true});}catch{return sendError(res,409,'Student is already in this club');} });
app.delete('/api/clubs/membership/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id); if(!id)return sendError(res,400,'Invalid membership'); const r=db.prepare('DELETE FROM club_members WHERE id=?').run(id); if(!r.changes)return sendError(res,404,'Membership not found');audit(req.user.id,'DELETE','club_member',id);res.json({ok:true}); });

app.get('/api/leaves', auth, (req,res) => {
  if(req.user.role==='student') return res.json(db.prepare('SELECT l.id,l.from_date,l.to_date,l.reason,l.status,l.faculty_note,l.created_at,l.reviewed_at FROM leave_requests l WHERE l.student_id=? ORDER BY l.created_at DESC').all(req.user.student_id));
  res.json(db.prepare('SELECT l.*,s.name,s.reg_no FROM leave_requests l JOIN students s ON s.id=l.student_id ORDER BY CASE l.status WHEN \'Pending\' THEN 0 ELSE 1 END,l.created_at DESC').all());
});
app.post('/api/leaves', auth, (req,res) => { const sid=req.user.role==='student'?req.user.student_id:int(req.body.student_id),from=clean(req.body.from_date,20),to=clean(req.body.to_date,20),reason=clean(req.body.reason,1000); if(!sid||!dateOk(from)||!dateOk(to)||from>to||!reason)return sendError(res,400,'Valid dates and reason are required'); const r=db.prepare('INSERT INTO leave_requests(student_id,from_date,to_date,reason,created_at) VALUES(?,?,?,?,?)').run(sid,from,to,reason,now());audit(req.user.id,'CREATE','leave_request',r.lastInsertRowid);res.json({ok:true,id:r.lastInsertRowid}); });
app.delete('/api/leaves/:id', auth, (req,res) => { const id=int(req.params.id); if(!id)return sendError(res,400,'Invalid leave request'); const l=db.prepare('SELECT * FROM leave_requests WHERE id=?').get(id); if(!l)return sendError(res,404,'Leave request not found'); if(req.user.role==='student' && l.student_id!==req.user.student_id)return sendError(res,403,'Not your leave request'); if(req.user.role==='student' && l.status!=='Pending')return sendError(res,409,'Only pending requests can be cancelled'); db.prepare('DELETE FROM leave_requests WHERE id=?').run(id);audit(req.user.id,'DELETE','leave_request',id);res.json({ok:true}); });
app.post('/api/leaves/:id/review', auth, facultyOnly, (req,res) => { const id=int(req.params.id),status=clean(req.body.status,20); if(!id||!['Approved','Rejected'].includes(status))return sendError(res,400,'Invalid review'); const note=clean(req.body.note,500); const r=db.prepare('UPDATE leave_requests SET status=?,faculty_note=?,reviewed_at=? WHERE id=?').run(status,note,now(),id);if(!r.changes)return sendError(res,404,'Leave request not found');audit(req.user.id,'REVIEW','leave_request',id,{status});res.json({ok:true}); });

app.get('/api/marks', auth, facultyOnly, (req,res) => { const sid=int(req.query.student_id); if(sid)return res.json(db.prepare('SELECT * FROM marks WHERE student_id=? ORDER BY id DESC').all(sid)); res.json(db.prepare('SELECT m.*,s.name,s.reg_no FROM marks m JOIN students s ON s.id=m.student_id ORDER BY m.id DESC LIMIT 500').all()); });
app.post('/api/marks', auth, facultyOnly, (req,res) => { const sid=int(req.body.student_id),code=clean(req.body.course_code,30),name=clean(req.body.course_name,120),assessment=clean(req.body.assessment,80),marks=Number(req.body.marks),max=Number(req.body.max_marks); if(!sid||!code||!name||!assessment||!Number.isFinite(marks)||!Number.isFinite(max)||max<=0||marks<0||marks>max)return sendError(res,400,'Invalid marks'); const r=db.prepare('INSERT INTO marks(student_id,course_code,course_name,assessment,marks,max_marks) VALUES(?,?,?,?,?,?)').run(sid,code,name,assessment,marks,max);audit(req.user.id,'CREATE','mark',r.lastInsertRowid,{student_id:sid});res.json({ok:true,id:r.lastInsertRowid}); });
app.put('/api/marks/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id); const m=db.prepare('SELECT * FROM marks WHERE id=?').get(id); if(!m)return sendError(res,404,'Mark not found'); const marks=Number(req.body.marks??m.marks),max=Number(req.body.max_marks??m.max_marks); if(!Number.isFinite(marks)||!Number.isFinite(max)||max<=0||marks<0||marks>max)return sendError(res,400,'Invalid marks'); db.prepare('UPDATE marks SET course_code=?,course_name=?,assessment=?,marks=?,max_marks=? WHERE id=?').run(clean(req.body.course_code??m.course_code,30),clean(req.body.course_name??m.course_name,120),clean(req.body.assessment??m.assessment,80),marks,max,id);audit(req.user.id,'UPDATE','mark',id);res.json({ok:true}); });
app.delete('/api/marks/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id); const r=db.prepare('DELETE FROM marks WHERE id=?').run(id);if(!r.changes)return sendError(res,404,'Mark not found');audit(req.user.id,'DELETE','mark',id);res.json({ok:true}); });

app.get('/api/extras', auth, facultyOnly, (req,res) => res.json(db.prepare('SELECT e.*,s.name,s.reg_no FROM extracurriculars e JOIN students s ON s.id=e.student_id ORDER BY e.date DESC').all()));
app.post('/api/extras', auth, facultyOnly, (req,res) => { const sid=int(req.body.student_id),activity=clean(req.body.activity,120),achievement=clean(req.body.achievement,500),date=clean(req.body.date,20); if(!sid||!activity||!dateOk(date))return sendError(res,400,'Student, activity and valid date are required'); const r=db.prepare('INSERT INTO extracurriculars(student_id,activity,achievement,date) VALUES(?,?,?,?)').run(sid,activity,achievement,date);audit(req.user.id,'CREATE','extracurricular',r.lastInsertRowid);res.json({ok:true,id:r.lastInsertRowid}); });
app.delete('/api/extras/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id); const r=db.prepare('DELETE FROM extracurriculars WHERE id=?').run(id);if(!r.changes)return sendError(res,404,'Activity not found');audit(req.user.id,'DELETE','extracurricular',id);res.json({ok:true}); });

app.get('/api/events', auth, (req,res) => {
  if(req.user.role==='student') return res.json(db.prepare('SELECT e.id,e.title,e.description,e.event_date,e.start_time,e.end_time,e.venue,c.name club_name FROM events e JOIN clubs c ON c.id=e.club_id WHERE e.club_id IN (SELECT club_id FROM club_members WHERE student_id=?) ORDER BY e.event_date,e.start_time').all(req.user.student_id));
  res.json(db.prepare('SELECT e.*,c.name club_name FROM events e JOIN clubs c ON c.id=e.club_id ORDER BY e.event_date,e.start_time').all());
});
app.post('/api/events', auth, facultyOnly, (req,res) => { const title=clean(req.body.title,150),description=clean(req.body.description,800),eventDate=clean(req.body.event_date,20),start=clean(req.body.start_time,10),end=clean(req.body.end_time,10),venue=clean(req.body.venue,120),clubId=int(req.body.club_id); if(!title||!dateOk(eventDate)||!/^\d{2}:\d{2}$/.test(start)||!/^\d{2}:\d{2}$/.test(end)||start>=end||!clubId)return sendError(res,400,'Title, date, valid time range and club are required');if(!db.prepare('SELECT id FROM clubs WHERE id=?').get(clubId))return sendError(res,404,'Club not found'); const r=db.prepare('INSERT INTO events(title,description,event_date,start_time,end_time,venue,club_id,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)').run(title,description,eventDate,start,end,venue,clubId,req.user.id,now());audit(req.user.id,'CREATE','event',r.lastInsertRowid,{club_id:clubId});res.json({ok:true,id:r.lastInsertRowid}); });
app.put('/api/events/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id),e=db.prepare('SELECT * FROM events WHERE id=?').get(id);if(!e)return sendError(res,404,'Event not found');const clubId=int(req.body.club_id??e.club_id),start=clean(req.body.start_time??e.start_time,10),end=clean(req.body.end_time??e.end_time,10),eventDate=clean(req.body.event_date??e.event_date,20);if(!clubId||!dateOk(eventDate)||!/^\d{2}:\d{2}$/.test(start)||!/^\d{2}:\d{2}$/.test(end)||start>=end)return sendError(res,400,'Invalid event data');db.prepare('UPDATE events SET title=?,description=?,event_date=?,start_time=?,end_time=?,venue=?,club_id=? WHERE id=?').run(clean(req.body.title??e.title,150),clean(req.body.description??e.description,800),eventDate,start,end,clean(req.body.venue??e.venue,120),clubId,id);audit(req.user.id,'UPDATE','event',id);res.json({ok:true}); });
app.delete('/api/events/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id);const r=db.prepare('DELETE FROM events WHERE id=?').run(id);if(!r.changes)return sendError(res,404,'Event not found');audit(req.user.id,'DELETE','event',id);res.json({ok:true}); });

app.get('/api/meetings', auth, (req,res) => res.json(db.prepare('SELECT m.*,u.display_name created_by_name FROM meetings m JOIN users u ON u.id=m.created_by ORDER BY m.meeting_date,m.start_time').all()));
app.post('/api/meetings', auth, facultyOnly, (req,res) => { const title=clean(req.body.title,150),date=clean(req.body.meeting_date,20),start=clean(req.body.start_time,10),end=clean(req.body.end_time,10);if(!title||!dateOk(date)||!/^\d{2}:\d{2}$/.test(start)||!/^\d{2}:\d{2}$/.test(end)||start>=end)return sendError(res,400,'Invalid meeting data');const r=db.prepare('INSERT INTO meetings(title,meeting_date,start_time,end_time,venue,notes,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)').run(title,date,start,end,clean(req.body.venue,120),clean(req.body.notes,800),req.user.id,now());audit(req.user.id,'CREATE','meeting',r.lastInsertRowid);res.json({ok:true,id:r.lastInsertRowid}); });
app.delete('/api/meetings/:id', auth, facultyOnly, (req,res) => { const id=int(req.params.id);const r=db.prepare('DELETE FROM meetings WHERE id=?').run(id);if(!r.changes)return sendError(res,404,'Meeting not found');audit(req.user.id,'DELETE','meeting',id);res.json({ok:true}); });

app.get('/api/courses', auth, (req,res) => res.json(db.prepare('SELECT * FROM courses ORDER BY semester,code').all()));
app.get('/api/co-attainment', auth, (req,res) => res.json(db.prepare(`SELECT c.code course_code,c.name course_name,co.code outcome_code,co.statement,ca.attainment,ca.academic_year FROM courses c JOIN course_outcomes co ON co.course_id=c.id LEFT JOIN co_attainment ca ON ca.outcome_id=co.id ORDER BY c.code,co.code`).all()));

function extractText(filePath,mime){if(mime==='text/plain'||mime==='text/csv'){try{return fs.readFileSync(filePath,'utf8').slice(0,30000);}catch{return '';}}return '';}
app.get('/api/documents', auth, facultyOnly, (_req,res)=>res.json(db.prepare('SELECT d.id,d.original_name,d.mime,d.size,d.category,d.ai_summary,d.created_at,u.display_name uploaded_by FROM documents d JOIN users u ON u.id=d.uploaded_by ORDER BY d.created_at DESC').all()));
app.post('/api/documents/upload', auth, facultyOnly, upload.single('file'), async (req,res)=>{if(!req.file)return sendError(res,400,'Choose a supported file');const category=clean(req.body.category||'General',60);const text=extractText(req.file.path,req.file.mimetype);const r=db.prepare('INSERT INTO documents(original_name,stored_name,mime,size,extracted_text,category,uploaded_by,created_at) VALUES(?,?,?,?,?,?,?,?)').run(req.file.originalname,req.file.filename,req.file.mimetype,req.file.size,text,category,req.user.id,now());audit(req.user.id,'CREATE','document',r.lastInsertRowid);res.json({ok:true,id:r.lastInsertRowid});});
app.delete('/api/documents/:id', auth, facultyOnly, (req,res)=>{const id=int(req.params.id),d=db.prepare('SELECT * FROM documents WHERE id=?').get(id);if(!d)return sendError(res,404,'Document not found');try{fs.unlinkSync(path.join(uploadDir,d.stored_name));}catch{}db.prepare('DELETE FROM documents WHERE id=?').run(id);audit(req.user.id,'DELETE','document',id);res.json({ok:true});});

async function externalAI(instruction, context, history=[]){
  // Prefer Gemini so CampusIQ can run without OpenAI API credits.
  // Gemini exposes an OpenAI-compatible Chat Completions endpoint.
  const geminiKey=process.env.GEMINI_API_KEY;
  const openaiKey=process.env.OPENAI_API_KEY||process.env.AI_API_KEY;
  const useGemini=Boolean(geminiKey);
  const apiKey=useGemini ? geminiKey : openaiKey;
  const apiUrl=useGemini
    ? (process.env.GEMINI_API_URL||'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions')
    : (process.env.AI_API_URL||'https://api.openai.com/v1/chat/completions');
  if(!apiKey) return null;

  try{
    const safeHistory=Array.isArray(history)?history
      .filter(m=>m&&['user','assistant'].includes(m.role)&&typeof m.content==='string')
      .slice(-10)
      .map(m=>({role:m.role,content:m.content.slice(0,4000)})):[];

    const instructions=`You are CampusIQ AI, the assistant inside a college student/faculty portal.

CORE BEHAVIOUR
- You are a real general-purpose assistant as well as a CampusIQ assistant. Answer normal everyday, academic, technical, writing, career, how-to and informational questions naturally. Do NOT force unrelated questions back to attendance, leave, clubs, or other portal features.
- For how-to questions, give actionable, step-by-step instructions. When the question is about CampusIQ, explain the exact workflow available in this application when that workflow is provided below.
- Separate general knowledge from CampusIQ-specific facts. Do not invent college policies, deadlines, permissions, procedures, links, or records.
- If a CampusIQ-specific rule or workflow is not provided, say that the portal information is not available and, if useful, give a clearly labelled general suggestion.
- Use the authenticated user's role correctly. Students can manage their own leave requests and view their own records. Faculty/admin users can review/manage institutional records according to the portal permissions. Do not assume that every faculty member is a teacher, HOD, coordinator, class adviser, or administrator: their specific job/responsibility is not known unless the user tells you or the portal context provides it.
- Address the user according to their role without making unsupported claims about their job. For example, say “As a faculty user…” rather than “As a class coordinator…” unless that responsibility is actually known.
- Never expose another student's private information. Never claim you performed an action unless the application actually provides an action for it and the user has used that action.
- Be concise but complete. For simple questions, answer directly. For procedures, use numbered steps and mention where to click in CampusIQ when relevant.

CAMPUSIQ WORKFLOWS AVAILABLE IN THIS BUILD
- Students: Dashboard, My Profile, My Leave Requests, and My Club Events. The student dashboard shows attendance, clubs, marks and pending leave count.
- Student leave: open “My Leave Requests” / “Leave & Authorization”; use “Request leave”; enter From date, To date and Reason; click “Submit leave request”. Pending requests can be cancelled. Status and any faculty note are shown in the leave table.
- Faculty/admin leave: open “Leave & Authorization” to see student requests. Pending requests can be Approved or Rejected; reviewing a request can include an optional faculty note. The portal does not provide a faculty self-leave application form in this build.
- Students: My Profile shows their own profile, attendance, clubs and marks. They cannot use the assistant to obtain another student's private records.
- Faculty/admin students: Students lets authorized users search/add/edit/delete student records and open a student's profile/details.
- Attendance: authorized faculty/admin users can mark attendance manually, use the voice attendance helper, review low-attendance alerts, save attendance and export attendance CSV.
- Clubs & Extracurriculars: authorized faculty/admin users can manage clubs, memberships and extracurricular records; students can view their own club information/events where available.
- Marks: authorized faculty/admin users can manage marks records.
- Meetings & Events: authorized faculty/admin users can schedule club events and meetings; students can view club events.
- CO / Attainment: users can view course outcomes and attainment records available in the portal.
- NAAC / NBA Documents: authorized faculty/admin users can upload documents, view them, generate/refresh an AI evidence draft, and delete documents.
- Audit Log: authorized faculty/admin users can view recent portal audit activity.

Authenticated user context (use only when relevant):
${context}

For a CampusIQ procedure, use the workflow above rather than inventing a different navigation path.`;

    const messages=[
      {role:'system',content:instructions},
      ...safeHistory,
      {role:'user',content:instruction}
    ];

    const controller=new AbortController();
    const timer=setTimeout(()=>controller.abort(),20000);
    const model=useGemini
      ? (process.env.GEMINI_MODEL||'gemini-3.8-flash')
      : (process.env.OPENAI_MODEL||process.env.AI_MODEL||'gpt-5.6-luna');

    const r=await fetch(apiUrl,{
      method:'POST',
      headers:{'Content-Type':'application/json','Authorization':`Bearer ${apiKey}`},
      body:JSON.stringify({model,messages,temperature:0.3,max_tokens:900}),
      signal:controller.signal
    });
    clearTimeout(timer);

    if(!r.ok){
      const detail=await r.text().catch(()=> '');
      console.error(`${useGemini?'Gemini':'OpenAI'} provider error:`,r.status,detail.slice(0,1000));
      return null;
    }
    const j=await r.json();
    return j.choices?.[0]?.message?.content?.trim()||null;
  }catch(e){
    console.error(`${useGemini?'Gemini':'AI'} provider request failed:`,e.message);
    return null;
  }
}
app.post('/api/documents/:id/ai-draft', auth, facultyOnly, async (req,res)=>{const id=int(req.params.id),d=db.prepare('SELECT * FROM documents WHERE id=?').get(id);if(!d)return sendError(res,404,'Document not found');const instruction=clean(req.body.instruction||'Create a structured evidence summary.',1200);const context=`Document: ${d.original_name}\nCategory: ${d.category}\nExtracted text:\n${d.extracted_text.slice(0,20000)}`;const external=await externalAI(instruction,context);const draft=external||`AI draft (local fallback)\n\nPurpose\n${instruction}\n\nEvidence available\n- ${d.original_name}\n- Category: ${d.category}\n- Extracted text available: ${d.extracted_text?'Yes':'No (binary document; upload text/PDF extraction service for full parsing)'}\n\nSuggested structure\n1. Context / purpose\n2. Evidence / records available\n3. Key observations\n4. Gaps requiring verification\n5. Action items\n\nImportant: verify this draft against the original document before official submission.`;db.prepare('UPDATE documents SET ai_summary=? WHERE id=?').run(draft,id);res.json({ok:true,draft});});

function aiContextForUser(req){
  const identity=`Authenticated role: ${req.user.role}. Username: ${req.user.username}.`;
  if(req.user.role==='student'){
    const p=profile(req.user.student_id,true);
    return `${identity}
This user is a student. They may discuss only their own portal records.
Own attendance: ${p.overallAttendance}%. Own clubs: ${p.clubs.map(c=>c.name).join(', ')||'none'}. Own marks records: ${p.marks.length}. Own pending leaves: ${p.leaves.filter(l=>l.status==='Pending').length}.`;
  }
  const low=db.prepare('SELECT s.name,s.reg_no,ROUND(100.0*SUM(a.present)/COUNT(*),1) attendance FROM students s JOIN attendance a ON a.student_id=s.id GROUP BY s.id HAVING attendance<75 ORDER BY attendance').all();
  const clubs=db.prepare('SELECT name,category FROM clubs ORDER BY name').all();
  const pending=db.prepare("SELECT COUNT(*) c FROM leave_requests WHERE status='Pending'").get().c;
  return `${identity}
This user is an authorized faculty/admin portal user. Their specific faculty job, department, coordinator status, HOD status, or teaching responsibility is not stored here; do not assume one.
Students: ${db.prepare('SELECT COUNT(*) c FROM students').get().c}. Low attendance: ${low.map(x=>`${x.name} ${x.attendance}%`).join(', ')||'none'}. Clubs: ${clubs.map(x=>x.name).join(', ')||'none'}. Pending leaves: ${pending}.`;
}
app.post('/api/ai/chat', auth, async (req,res)=>{
  const message=clean(req.body.message,2000);
  if(!message)return sendError(res,400,'Message is required');
  const context=aiContextForUser(req);
  const history=Array.isArray(req.body.history)?req.body.history:[];
  const external=await externalAI(message,context,history);
  if(external)return res.json({answer:external,source:process.env.GEMINI_API_KEY?'gemini':'openai'});

  // Intent-aware local fallback. This prevents CampusIQ procedure questions
  // from being incorrectly answered with a database count when the AI provider
  // is unavailable or misconfigured.
  const lower=message.toLowerCase();
  let answer='';
  const asksHowToLeave=/(how|where|steps|apply|request|submit|take|put|create).*(leave)|leave.*(how|where|steps|apply|request|submit|take|put|create)/i.test(message);
  const asksLeaveStatus=/(pending|status|approved|rejected|my leave|leave requests?)/i.test(message) && !asksHowToLeave;
  if(req.user.role==='student' && asksHowToLeave){
    answer='To apply for leave in CampusIQ:\n\n1. Open “My Leave Requests” from the sidebar.\n2. In “Request leave”, choose the From date and To date.\n3. Enter your reason for leave.\n4. Click “Submit leave request”.\n5. Your request will appear in the leave table with its current status. Pending requests can be cancelled.\n\nIf you meant your college’s leave policy (such as how many days are allowed or what documents are required), that policy is not stored in this CampusIQ build.';
  }else if(req.user.role!=='student' && asksHowToLeave){
    answer='For a faculty/admin user, CampusIQ provides leave authorization rather than a faculty self-leave form. Open “Leave & Authorization” to review student leave requests. Pending requests can be Approved or Rejected, and you can add an optional faculty note.';
  }else if(req.user.role==='student' && asksLeaveStatus){
    answer=`You have ${profile(req.user.student_id,true).leaves.filter(l=>l.status==='Pending').length} pending leave request(s). Open “My Leave Requests” to see each request’s status and any faculty note.`;
  }else if(req.user.role==='student' && lower.includes('attendance')){
    answer=`Your current attendance is ${profile(req.user.student_id,true).overallAttendance}%.`;
  }else if(req.user.role==='student' && lower.includes('club')){
    answer=`You are currently associated with: ${profile(req.user.student_id,true).clubs.map(c=>c.name).join(', ')||'no clubs'}.`;
  }else if(req.user.role==='student' && lower.includes('mark')){
    answer=`You have ${profile(req.user.student_id,true).marks.length} mark record(s).`;
  }else if(req.user.role!=='student' && lower.includes('attendance')){
    const low=db.prepare('SELECT COUNT(*) c FROM (SELECT student_id,100.0*SUM(present)/COUNT(*) pct FROM attendance GROUP BY student_id HAVING pct<75)').get().c;
    answer=`There are ${low} student(s) currently below 75% attendance.`;
  }else if(req.user.role!=='student' && lower.includes('leave')){
    answer=`There are ${db.prepare("SELECT COUNT(*) c FROM leave_requests WHERE status='Pending'").get().c} pending student leave request(s). Open “Leave & Authorization” to review them.`;
  }else if(req.user.role!=='student' && lower.includes('club')){
    answer=`CampusIQ currently has ${db.prepare('SELECT COUNT(*) c FROM clubs').get().c} clubs.`;
  }else{
    answer='The AI service did not return a response. Please check that your GEMINI_API_KEY is in the .env file (not .env.example), then restart CampusIQ with npm start. CampusIQ-specific procedures are still available through the portal.';
  }
  res.json({answer,source:'local-fallback'});
});

app.get('/api/audit', auth, facultyOnly, (_req,res)=>res.json(db.prepare('SELECT a.*,u.display_name FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC LIMIT 300').all()));
app.get('/api/export/attendance.csv', auth, facultyOnly, (_req,res)=>{const rows=db.prepare('SELECT a.date,a.subject,s.reg_no,s.name,a.present,a.source FROM attendance a JOIN students s ON s.id=a.student_id ORDER BY a.date DESC,s.name').all();const csv=['date,subject,reg_no,name,present,source',...rows.map(r=>[r.date,r.subject,r.reg_no,r.name,r.present?'Present':'Absent',r.source].map(v=>`"${String(v).replace(/"/g,'""')}"`).join(','))].join('\n');res.setHeader('Content-Type','text/csv');res.setHeader('Content-Disposition','attachment; filename="campusiq-attendance.csv"');res.send(csv);});

app.use(express.static(path.join(root,'public')));
app.use((req,res)=>res.sendFile(path.join(root,'public','index.html')));
app.use((err,_req,res,_next)=>{if(err instanceof multer.MulterError)return sendError(res,400,err.message);return sendError(res,500,'Server error');});
app.listen(PORT,()=>console.log(`CampusIQ running on http://localhost:${PORT}`));
