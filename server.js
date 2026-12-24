'use strict';
/* Farmer First DMS server. Node.js 22+, SQLite (built in), no npm packages needed. */
const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 3000, HOST = process.env.HOST || '0.0.0.0';
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const SECURE = process.env.COOKIE_SECURE === '1';
const TZMIN = process.env.TZ_OFFSET_MIN != null ? +process.env.TZ_OFFSET_MIN : 330; // India
const SESS_MS = 12 * 3600e3, LOCKN = 5, LOCKMS = 15 * 60e3, MAXBODY = 8 * 1024 * 1024;
fs.mkdirSync(path.join(DATA, 'backups'), { recursive: true });
const db = new DatabaseSync(path.join(DATA, 'ffdms.db'));
db.exec(`PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS rec(n INTEGER PRIMARY KEY AUTOINCREMENT,c TEXT NOT NULL,k TEXT NOT NULL,v TEXT,rev INTEGER NOT NULL,ts TEXT NOT NULL,uid TEXT,UNIQUE(c,k));
CREATE INDEX IF NOT EXISTS rec_rev ON rec(rev);
CREATE TABLE IF NOT EXISTS cred(id TEXT PRIMARY KEY,salt TEXT NOT NULL,hash TEXT NOT NULL,must INTEGER NOT NULL DEFAULT 1,fails INTEGER NOT NULL DEFAULT 0,locked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sess(tok TEXT PRIMARY KEY,uid TEXT NOT NULL,exp INTEGER NOT NULL,must INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS photo(id TEXT PRIMARY KEY,data TEXT NOT NULL,uid TEXT,ts TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);`);

/* ---------- collections ---------- */
const RECS = new Set(['task', 'mr', 'dq', 'pdt', 'pdc', 'spp', 'spc', 'spm', 'sr', 'qt', 'dqg', 'fnr', 'jc', 'pbm', 'emp', 'farmers', 'enq', 'fu', 'appr', 'att', 'leaves', 'claims', 'inc', 'pay', 'audit', 'vis', 'plan', 'tg', 'lt', 'adv', 'hol', 'ssp', 'sspc', 'refr', 'spsu', 'sppo', 'spad', 'spcs', 'sprq', 'spwc', 'stx', 'tcl', 'tv', 'tcc', 'tct', 'uvc', 'acv', 'acx', 'acvn', 'acin', 'acfu', 'acpb', 'acpr', 'sdf', 'scm', 'rcc', 'rcf', 'rcl', 'rctg', 'acdc', 'acdo', 'acs', 'invs']);
const OBJS = new Set(['bal', 'cfg', 'irate', 'asg', 'brm', 'pts', 'vc', 'attClose', 'cvh']);
const BLOBS = new Set(['rr', 'tm', 'im', 'plans', 'loc', 'br', 'vp', 'vo', 'lr', 'src', 'walk', 'pt', 'pm', 'dept', 'fut', 'ct', 'tp', 'tbm']);
const known = c => RECS.has(c) || OBJS.has(c) || BLOBS.has(c);

/* ---------- small helpers ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const tnow = () => new Date(Date.now() + TZMIN * 60e3).toISOString().slice(0, 16);
const rid = n => crypto.randomBytes(n).toString('hex');
let REV = (db.prepare('SELECT COALESCE(MAX(rev),0) m FROM rec').get().m) | 0;
const q = {
  get: db.prepare('SELECT n,c,k,v,rev FROM rec WHERE c=? AND k=?'),
  byc: db.prepare('SELECT n,k,v,rev FROM rec WHERE c=? AND v IS NOT NULL ORDER BY n'),
  all: db.prepare('SELECT n,c,k,v,rev FROM rec WHERE v IS NOT NULL ORDER BY n'),
  since: db.prepare('SELECT n,c,k,v,rev FROM rec WHERE rev>? ORDER BY rev,n'),
  up: db.prepare('INSERT INTO rec(c,k,v,rev,ts,uid) VALUES(?,?,?,?,?,?) ON CONFLICT(c,k) DO UPDATE SET v=excluded.v,rev=excluded.rev,ts=excluded.ts,uid=excluded.uid'),
  metaG: db.prepare('SELECT v FROM meta WHERE k=?'), metaS: db.prepare('INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v'),
};
const meta = (k, d) => { const r = q.metaG.get(k); return r ? r.v : d; };
const tx = f => { db.exec('BEGIN IMMEDIATE'); try { const r = f(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } };
function putRec(c, k, v, uid) { const rev = ++REV; q.up.run(c, k, v == null ? null : JSON.stringify(v), rev, tnow(), uid || null); return rev; }
function audit(u, a, r, d) { const i = rid(4); putRec('audit', i, { i, t: tnow(), u: u || '-', a, r: r || '', d: d || '' }, u); }

/* ---------- passwords ---------- */
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }, (e, k) => e ? rej(e) : res(k.toString('hex'))));
const pwBad = (pw, id) => typeof pw !== 'string' || pw.length < 8 ? 'Use at least 8 characters' : pw.length > 100 ? 'Password is too long' : !/[A-Za-z]/.test(pw) || !/\d/.test(pw) ? 'Use both letters and numbers' : pw.toLowerCase() === String(id).toLowerCase() ? 'Choose a different password' : '';
async function setPw(id, pw, must) { const salt = rid(16), hash = await scrypt(pw, salt); db.prepare('INSERT INTO cred(id,salt,hash,must,fails,locked) VALUES(?,?,?,?,0,0) ON CONFLICT(id) DO UPDATE SET salt=excluded.salt,hash=excluded.hash,must=excluded.must,fails=0,locked=0').run(id, salt, hash, must ? 1 : 0); }
const tempPw = () => 'Ff' + rid(3) + '@' + (10 + crypto.randomInt(90));

/* ---------- people and roles ---------- */
const empRec = id => { const r = q.get.get('emp', id); return r && r.v ? JSON.parse(r.v) : null; };
const okSt = e => e && ['Active', 'Probation', 'On Leave'].includes(e.st);
const has = (u, ...r) => r.some(x => u.roles.includes(x) || (x === 'Sales Manager' && u.roles.includes('Telecaller Manager')) || (x === 'Service Manager' && u.roles.includes('Service Advisor')));
const OWNER = u => has(u, 'Owner'), HRP = u => has(u, 'Owner', 'General Manager', 'HR Manager'), GMP = u => has(u, 'Owner', 'General Manager');
const MGP = u => has(u, 'Owner', 'General Manager', 'Sales Manager'), PMP = u => MGP(u) || HRP(u) || has(u, 'Admin');
const PAYP = u => has(u, 'Head Accountant', 'Accountant', 'Owner'), SALES = u => MGP(u) || has(u, 'Salesman', 'Telecaller');
const SMonly = u => has(u, 'Sales Manager') && !has(u, 'Owner', 'General Manager', 'HR Manager');
function allEmps() { return q.byc.all('emp').map(r => JSON.parse(r.v)); }
function teamIds(mid, emps) {
  const brm = {}; q.byc.all('brm').forEach(r => brm[r.k] = JSON.parse(r.v));
  const br = (() => { const r = q.get.get('br', '*'); return r && r.v ? JSON.parse(r.v) : []; })();
  const firstSM = (emps.find(x => (x.roles.includes('Sales Manager') || x.roles.includes('Telecaller Manager')) && okSt(x)) || {}).id || '';
  const isTC = x => x.roles.includes('Telecaller') && !x.roles.includes('Salesman');
  const firstSV = (emps.find(x => x.roles.includes('Service Manager') && okSt(x)) || {}).id || '';
  const mgrOf = x => x.roles.includes('Mechanic') ? (x.mgr || firstSV) : (x.mgr || brm[isTC(x) ? br[0] : x.br] || firstSM);
  return new Set(emps.filter(x => x.id !== mid && (x.roles.includes('Salesman') || x.roles.includes('Telecaller') || x.roles.includes('Mechanic')) && mgrOf(x) === mid).map(x => x.id));
}

/* ---------- read rules: what each person may receive ---------- */
const SALARY = ['basic', 'hra', 'al', 'esic', 'pf', 'uan'];
function makeViewer(u) {
  let team = null;
  const T = () => team || (team = teamIds(u.id, allEmps()));
  const wide = c => OWNER(u) || HRP(u) || (c === 'att' ? false : false);
  const scope = emp => OWNER(u) || GMP(u) || HRP(u) || emp === u.id || (SMonly(u) && T().has(emp));
  const payScope = emp => OWNER(u) || HRP(u) || PAYP(u) || emp === u.id || (GMP(u) && false) || (SMonly(u) && false);
  return function view(c, k, v) {
    if (v == null) return v;
    switch (c) {
      case 'emp': if (HRP(u) || PAYP(u) || k === u.id) return v; { const o = { ...v }; SALARY.forEach(f => delete o[f]); return o; }
      case 'audit': return OWNER(u) ? v : null;
      case 'sr': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Cashier', 'Service Manager') || v.by === u.id || v.asg === u.id || (SMonly(u) && T().has(v.by))) ? v : null;
      case 'jc': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Cashier', 'Service Manager') || v.mc === u.id || v.rb === u.id || (SMonly(u) && T().has(v.rb))) ? v : null;
      case 'pbm': return (OWNER(u) || GMP(u) || has(u, 'Service Manager', 'Mechanic')) ? v : null;
      case 'dqg': return (OWNER(u) || GMP(u) || PAYP(u) || v.sm === u.id || (SMonly(u) && T().has(v.sm))) ? v : null;
      case 'qt': return (OWNER(u) || GMP(u) || v.by === u.id || v.sm === u.id || (SMonly(u) && (T().has(v.by) || T().has(v.sm)))) ? v : null;
      case 'stx': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Service Manager', 'Spare Parts Manager')) ? v : null;
      case 'tcl': return (MGP(u) && (!SMonly(u) || T().has(v.by))) || v.by === u.id ? v : null;
      case 'tcc': case 'tct': return (MGP(u) || has(u, 'Telecaller')) ? v : null;
      case 'tv': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Sales Manager', 'Service Manager') || v.who === u.id) ? v : null;
      case 'spp': case 'spm': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Service Manager', 'Mechanic', 'Spare Parts Manager')) ? v : null;
      case 'spsu': case 'sppo': case 'spad': case 'spcs': case 'spwc': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Service Manager', 'Spare Parts Manager')) ? v : null;
      case 'sprq': return (OWNER(u) || GMP(u) || has(u, 'Service Manager', 'Spare Parts Manager') || v.by === u.id) ? v : null;
      case 'acv': case 'acx': case 'acvn': case 'acin': case 'acfu': case 'acpb': case 'acpr': case 'acdc': case 'acdo': case 'acs': case 'invs': return (OWNER(u) || GMP(u) || PAYP(u)) ? v : null;
      case 'scm': return SALES(u) || HRP(u) || PAYP(u) || has(u, 'Service Manager') ? v : null;
      case 'sdf': {
        if (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Service Manager')) return v;
        const r0 = q.get.get('enq', v.id), ev0 = r0 && r0.v ? JSON.parse(r0.v) : null;
        if (ev0 && has(u, 'Retail Manager', 'Retail Executive', 'Recovery Manager', 'Recovery Executive') && (ev0.fin === 'Yes' || v.fn)) return v;
        if (ev0 && has(u, 'RTO') && ev0.deliv) return v;
        return ev0 && (ev0.cur === u.id || (SMonly(u) && T().has(ev0.cur))) ? v : null;
      }
      case 'rcc': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Recovery Manager') || (has(u, 'Recovery Executive') && v.ex === u.id)) ? v : null;
      case 'rcf': case 'rcl': {
        if (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Recovery Manager')) return v;
        if (!has(u, 'Recovery Executive')) return null;
        if (v.by === u.id) return v;
        const r0 = q.get.get('rcc', v.key), cv = r0 && r0.v ? JSON.parse(r0.v) : null;
        return cv && cv.ex === u.id ? v : null;
      }
      case 'rctg': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Recovery Manager') || (has(u, 'Recovery Executive') && (v.ex === u.id || v.ex === 'ALL'))) ? v : null;
      case 'spc': return (OWNER(u) || GMP(u) || PAYP(u) || has(u, 'Service Manager', 'Spare Parts Manager')) ? v : null;
      case 'dq': case 'pdc': return (OWNER(u) || GMP(u) || PAYP(u)) ? v : null;
      case 'fnr': return (OWNER(u) || GMP(u) || PAYP(u)) ? v : { id: v.id, name: v.name, st: v.st };
      case 'mr': return (OWNER(u) || GMP(u) || HRP(u) || v.emp === u.id || ((SMonly(u) || has(u, 'Service Manager')) && T().has(v.emp))) ? v : null;
      case 'task': return (OWNER(u) || GMP(u) || v.to === u.id || v.by === u.id || (SMonly(u) && T().has(v.to))) ? v : null;
      case 'att': case 'leaves': return (scope(v.emp) || (c === 'att' && has(u, 'Service Manager') && T().has(v.emp))) ? v : null;
      case 'claims': case 'inc': return (scope(v.emp) || PAYP(u)) ? v : null;
      case 'adv': return (HRP(u) || PAYP(u) || v.emp === u.id) ? v : null;
      case 'bal': return scope(k) ? v : null;
      case 'pay': return (HRP(u) || PAYP(u)) ? v : { ...v, rows: (v.rows || []).filter(r => r.emp === u.id) };
      default: return v;
    }
  };
}

/* ---------- write rules ---------- */
// A new or changed meter start must not be lower than the same person's previous recorded end reading.
function meterOk(u, oldV, newV) {
  if (!newV || newV.m1 == null || (oldV && oldV.m1 === newV.m1)) return true;
  if (newV.rp) { // lower start allowed only for the General Manager/Owner, or with an approved reset request
    if (GMP(u)) return true;
    const r = newV.rq && q.get.get('mr', newV.rq), m = r && r.v ? JSON.parse(r.v) : null;
    return !!m && m.emp === newV.emp && m.new === +newV.m1 && (m.st === 'Approved' || (m.st === 'Used' && m.ud === newV.date));
  }
  let pv = null;
  for (const r of q.byc.all('att')) {
    let x; try { x = JSON.parse(r.v); } catch (e) { continue; }
    if (x.emp === newV.emp && x.date < newV.date && x.m2 != null && (!pv || x.date > pv.date)) pv = x;
  }
  return !pv || +newV.m1 >= +pv.m2;
}
function canWrite(u, c, k, oldV, newV) {
  if (c === 'audit') return !oldV && newV != null && newV.u === u.id; // append only, stamped as the writer
  if (c === 'att' && !meterOk(u, oldV, newV)) return false;
  if (OWNER(u)) return true;
  const rec = newV != null ? newV : oldV, self = rec && rec.emp === u.id;
  switch (c) {
    case 'emp': return HRP(u);
    case 'pbm': return !!newV && newV.id === k && typeof newV.l4 === 'string' && newV.l4.length <= 80 && (GMP(u) || u.roles.includes('Service Manager'));
    case 'dq': case 'dqg': case 'pdt': case 'pdc': case 'uvc': case 'fnr': return GMP(u) || PAYP(u);
    case 'qt': {
      if (!oldV) return !!newV && newV.by === u.id && newV.st === 'Given' && (has(u, 'Salesman', 'Sales Manager') || GMP(u)) && Array.isArray(newV.lines) && newV.lines.length > 0 && newV.lines.length <= 10;
      if (!newV) return false;
      const FX = ['id', 'fid', 'fn', 'fm', 'fv', 'lines', 'vu', 'nt', 'by', 'sm', 'cd'];
      if (!FX.every(f => JSON.stringify(oldV[f]) === JSON.stringify(newV[f]))) return false;
      return oldV.st === 'Given' && ['Accepted', 'Declined', 'Revised'].includes(newV.st) && (newV.st !== 'Revised' || (typeof newV.rb === 'string' && newV.rb.length < 20)) && (oldV.by === u.id || oldV.sm === u.id || GMP(u) || (SMonly(u) && (teamIds(u.id, allEmps()).has(oldV.by) || teamIds(u.id, allEmps()).has(oldV.sm))));
    }
    case 'jc': {
      if (!newV || newV.id !== k) return false;
      const srr = (() => { const r = q.get.get('sr', k); return r && r.v ? JSON.parse(r.v) : null; })();
      if (!srr) return false;
      if (GMP(u) || has(u, 'Service Manager')) return true;
      const same = (fl) => Object.keys({ ...(oldV || {}), ...newV }).every(f => fl.includes(f) || JSON.stringify((oldV || {})[f]) === JSON.stringify(newV[f]));
      if (has(u, 'Spare Parts Manager') && oldV && !(oldV.bl === 'Paid' || oldV.inv) && same(['parts'])) return true;
      if (has(u, 'Mechanic') && srr.asg === u.id && ['Accepted', 'On the way', 'In progress', 'Parts pending'].includes(srr.st)) {
        if (oldV && (oldV.bl === 'Paid' || oldV.inv)) return false;
        if (!Array.isArray(newV.parts) || newV.parts.length > 20) return false;
        if (!oldV) return newV.rb === srr.by && newV.mc === srr.asg && newV.fn === srr.fn && newV.fm === srr.fm && newV.eq === srr.eq && newV.typ === srr.typ && newV.cd === srr.cd && !newV.cv && !newV.bl && !(+newV.la) && !(+newV.wv);
        const keep = (oldV.parts || []);
        const cv0 = oldV.cv || oldV.cs; // paid jobs: work starts only after the customer approves the estimate
        if (newV.ws && !oldV.ws && cv0 && !['Warranty', 'AMC', 'Goodwill'].includes(cv0) && !(oldV.qt && oldV.qt.ap === 'Approved')) return false;
        return same(['hr', 'fd', 'wk', 'lh', 'nd', 'parts', 'sg', 'rt', 'fb', 'dn', 'ws', 'we', 'rvc', 'cr', 'dg']) && newV.parts.length >= keep.length && JSON.stringify(newV.parts.slice(0, keep.length)) === JSON.stringify(keep);
      }
      if (has(u, 'Mechanic') && srr.asg === u.id && srr.st === 'Done' && oldV && !oldV.dn && newV.dn && same(['dn', 'cr']) && (oldV.cr || newV.cr)) return true;
      if ((PAYP(u) || has(u, 'Cashier')) && oldV && oldV.cv) {
        if (!oldV.inv && newV.inv && srr.st === 'Done' && same(['inv', 'invd'])) return true; // invoice generated
        if (oldV.inv && !oldV.bl && newV.bl === 'Received' && newV.rcb === u.id && same(['bl', 'pm', 'pdt', 'pref', 'rcb', 'rn'])) return true; // payment receipt
        if (PAYP(u) && oldV.bl === 'Received' && newV.bl === 'Paid' && oldV.rcb !== u.id && newV.cf === u.id && same(['bl', 'cf', 'cfd'])) return true; // accounts confirmation
      }
      return false;
    }
    case 'sr': {
      const sv = GMP(u) || has(u, 'Service Manager');
      if (!oldV) return !!newV && newV.by === u.id && newV.st === 'New' && (sv || has(u, 'Salesman', 'Telecaller', 'Sales Manager'));
      if (!newV) return false;
      const FX = ['id', 'fid', 'fn', 'fm', 'fv', 'eq', 'typ', 'pri', 'desc', 'pd', 'by', 'cd'];
      if (!FX.every(f => JSON.stringify(oldV[f]) === JSON.stringify(newV[f]))) return false;
      if (sv) return true;
      if (oldV.by === u.id && oldV.st === 'New' && newV.st === 'Cancelled' && newV.asg === oldV.asg) return true;
      return oldV.asg === u.id && newV.asg === oldV.asg && newV.lc === oldV.lc && newV.vd === oldV.vd && ((['Accepted', 'On the way', 'In progress', 'Parts pending'].includes(oldV.st) && ['On the way', 'In progress', 'Parts pending', 'Done'].includes(newV.st)) || oldV.st === newV.st);
    }
    case 'acvn': case 'acin': case 'acfu': case 'acdo': case 'invs': return GMP(u) || PAYP(u);
    case 'acpr': return !oldV && !!newV && newV.by === u.id && newV.st === 'Posted' && (GMP(u) || PAYP(u)) && +newV.tot > 0;
    case 'acpb': {
      if (!oldV) return !!newV && newV.by === u.id && newV.st === 'Posted' && (GMP(u) || PAYP(u)) && +newV.tot > 0;
      if (!newV) return false;
      const FXB = Object.keys({ ...oldV, ...newV }).every(f => ['st', 'cb', 'cr', 'cd'].includes(f) || JSON.stringify(oldV[f]) === JSON.stringify(newV[f]));
      return FXB && oldV.st === 'Posted' && newV.st === 'Cancelled' && newV.cb === u.id && (GMP(u) || has(u, 'Head Accountant'));
    }
    case 'rcc': {
      const RM = GMP(u) || PAYP(u) || has(u, 'Recovery Manager');
      if (!oldV) return !!newV && RM;
      if (!newV) return false;
      if (RM) return true;
      if (!has(u, 'Recovery Executive') || oldV.ex !== u.id) return false;
      const FXR = Object.keys({ ...oldV, ...newV }).every(f => ['st', 'pr', 'nx', 'lf', 'ln'].includes(f) || JSON.stringify(oldV[f]) === JSON.stringify(newV[f]));
      return FXR && ['Open', 'Promise to pay', 'Dispute'].includes(oldV.st) && ['Open', 'Promise to pay', 'Dispute'].includes(newV.st);
    }
    case 'rcf': case 'rcl': {
      const myCase = () => { const r0 = q.get.get('rcc', rec && rec.key), cv = r0 && r0.v ? JSON.parse(r0.v) : null; return !!cv && cv.ex === u.id && !['Closed', 'Recovered'].includes(cv.st); };
      if (c === 'rcf') return !oldV && !!newV && newV.by === u.id && (GMP(u) || has(u, 'Recovery Manager') || (has(u, 'Recovery Executive') && myCase()));
      if (!oldV) return !!newV && newV.by === u.id && newV.st === 'Pending' && +newV.amt > 0 && (GMP(u) || has(u, 'Recovery Manager') || (has(u, 'Recovery Executive') && myCase()));
      if (!newV) return false;
      const FXL = Object.keys({ ...oldV, ...newV }).every(f => ['st', 'ab', 'ad', 'rn', 'vo', 'ac'].includes(f) || JSON.stringify(oldV[f]) === JSON.stringify(newV[f]));
      return FXL && oldV.st === 'Pending' && ['Confirmed', 'Rejected'].includes(newV.st) && newV.ab === u.id && (GMP(u) || has(u, 'Head Accountant', 'Accountant'));
    }
    case 'rctg': return GMP(u) || has(u, 'Recovery Manager');
    case 'acs': case 'acdc': return GMP(u) || has(u, 'Head Accountant');
    case 'acv': {
      if (!oldV) {
        if (!newV || newV.by !== u.id || !(GMP(u) || PAYP(u)) || !(+newV.amt > 0)) return false;
        const custRcpt = newV.ty === 'Receipt' && newV.pt === 'Customer';
        if (newV.st === 'Pending approval') return custRcpt && typeof newV.mr === 'string' && /^[A-Za-z0-9][A-Za-z0-9\/\-]{0,19}$/.test(newV.mr);
        return newV.st === 'Posted' && (!custRcpt || GMP(u));
      }
      if (!newV) return false;
      if (oldV.st === 'Pending approval') {
        const FXA = Object.keys({ ...oldV, ...newV }).every(f => ['st', 'ap', 'ad', 'rj'].includes(f) || JSON.stringify(oldV[f]) === JSON.stringify(newV[f]));
        return FXA && GMP(u) && oldV.by !== u.id && newV.ap === u.id && (newV.st === 'Posted' || (newV.st === 'Rejected' && typeof newV.rj === 'string' && newV.rj.length >= 3));
      }
      const FXV = Object.keys({ ...oldV, ...newV }).every(f => ['st', 'cb', 'cr'].includes(f) || JSON.stringify(oldV[f]) === JSON.stringify(newV[f]));
      return FXV && oldV.st === 'Posted' && newV.st === 'Cancelled' && (GMP(u) || has(u, 'Head Accountant')) && !oldV.lk;
    }
    case 'acx': {
      if (!oldV) return !!newV && newV.by === u.id && newV.st === 'Pending' && (GMP(u) || PAYP(u));
      if (!newV) return false;
      const FXX = Object.keys({ ...oldV, ...newV }).every(f => ['st', 'ab', 'ad', 'rn'].includes(f) || JSON.stringify(oldV[f]) === JSON.stringify(newV[f]));
      if (!FXX || oldV.st === newV.st) return FXX && (GMP(u) || PAYP(u));
      const sr = q.get.get('acs', 'main'), lim = sr && sr.v ? (JSON.parse(sr.v).lim ?? 10000) : 10000;
      return oldV.st === 'Pending' && ['Approved', 'Rejected'].includes(newV.st) && newV.ab === u.id && oldV.by !== u.id && (GMP(u) || has(u, 'Head Accountant')) && (newV.st === 'Rejected' || oldV.amt <= lim || GMP(u));
    }
    case 'sppo': {
      if (GMP(u) || has(u, 'Spare Parts Manager')) return true;
      if (!PAYP(u) || !oldV || !newV) return false; // accounts: only the receipt side of an order (received quantities, receipts, status) changes
      const strip = o => JSON.stringify({ ...o, st: 0, grn: 0, lines: (o.lines || []).map(l => ({ ...l, rq: 0 })) });
      return strip(oldV) === strip(newV) && ['Ordered', 'Part received', 'Received'].includes(newV.st);
    }
    case 'spsu': return GMP(u) || has(u, 'Spare Parts Manager');
    case 'spcs': {
      if (GMP(u) || has(u, 'Spare Parts Manager')) return true;
      // accounts: only confirm the money of a counter sale (rc, vo, ab, ad, wa)
      if (!PAYP(u) || !oldV || !newV || oldV.rc !== 'Pending' || newV.rc !== 'Confirmed' || newV.ab !== u.id) return false;
      const keep = o => JSON.stringify({ ...o, rc: 0, vo: 0, ab: 0, ad: 0, wa: 0 });
      return keep(oldV) === keep(newV);
    }
    case 'spwc': return GMP(u) || PAYP(u) || has(u, 'Service Manager', 'Spare Parts Manager');
    case 'spad': {
      if (!oldV) return !!newV && newV.st === 'Pending' && newV.by === u.id && (GMP(u) || has(u, 'Spare Parts Manager'));
      if (!newV) return false;
      return oldV.st === 'Pending' && ['Approved', 'Rejected'].includes(newV.st) && GMP(u) && newV.ab === u.id && JSON.stringify(oldV.lines) === JSON.stringify(newV.lines);
    }
    case 'sprq': {
      if (!oldV) return !!newV && newV.st === 'Requested' && newV.by === u.id && (has(u, 'Mechanic', 'Service Manager', 'Spare Parts Manager') || GMP(u));
      if (!newV) return false;
      return oldV.st === 'Requested' && ['Issued', 'Rejected'].includes(newV.st) && (GMP(u) || has(u, 'Service Manager', 'Spare Parts Manager')) && oldV.pid === newV.pid && oldV.q === newV.q && oldV.job === newV.job;
    }
    case 'spp': case 'spc': return GMP(u) || PAYP(u) || has(u, 'Service Manager', 'Spare Parts Manager');
    case 'tcl': {
      const OUTS = ['Connected - interested', 'Connected - call back later', 'Connected - not interested', 'Connected - other', 'No answer', 'Busy', 'Switched off / not reachable', 'Wrong number'];
      if (oldV || !newV || newV.by !== u.id || !(has(u, 'Telecaller') || GMP(u))) return false;
      if (typeof newV.fid !== 'string' || typeof newV.note !== 'string' || newV.note.length > 500) return false;
      if (newV.ho) return newV.out === 'Handed over' && !!newV.ho.to && typeof newV.ho.to === 'string' && typeof newV.ho.at === 'string' && !!empRec(newV.ho.to);
      return OUTS.includes(newV.out);
    }
    case 'tv': {
      const TVT = ['visit', 'pay', 'deal', 'dlv', 'svf', 'svr', 'ins', 'rto', 'amc', 'emi', 'rec', 'ref'], TVR = ['Verified', 'Issue', 'Retry', 'Wrong number', 'Declined', 'Booked', 'Later', 'Done', 'Unreachable'];
      const str = (x, n) => typeof x === 'string' && x.length <= n;
      if (!newV || typeof newV !== 'object' || newV.id !== k || !/^[A-Za-z0-9_.:-]{3,80}$/.test(k)) return false;
      const MGR = GMP(u) || has(u, 'Sales Manager', 'Service Manager');
      if (!oldV) {
        if (!(MGR || PAYP(u))) return false;
        return TVT.includes(newV.vt) && str(newV.ref, 90) && str(newV.fid, 30) && str(newV.info, 260) && str(newV.who, 20) && str(newV.sm, 20) && str(newV.due, 10) && str(newV.d, 10)
          && (!newV.who || !!empRec(newV.who)) && newV.st === 'Pending' && !newV.res && (newV.att || []).length === 0 && (newV.amt === undefined || (typeof newV.amt === 'number' && newV.amt >= 0 && newV.amt < 1e10));
      }
      const FIX = ['id', 'vt', 'ref', 'fid', 'd', 'due', 'info', 'sm', 'amt'];
      if (FIX.some(f => JSON.stringify(oldV[f]) !== JSON.stringify(newV[f]))) return false;
      const OTHER = ['who', 'st', 'res', 'rt', 'fa', 'note', 'att', 'nx', 'by', 'at', 'iss', 'pd'];
      const rest = o => { const c = { ...o }; OTHER.forEach(f => delete c[f]); return JSON.stringify(Object.keys(c).sort().map(f => [f, c[f]])); };
      if (rest(oldV) !== rest(newV)) return false;
      const issOK = (a, b) => JSON.stringify(a || null) === JSON.stringify(b || null);
      if (oldV.st === 'Pending' && (oldV.who === u.id && has(u, 'Telecaller') || GMP(u))) {
        if (newV.who !== oldV.who || !['Pending', 'Done'].includes(newV.st) || !Array.isArray(newV.att) || newV.att.length > 12 || newV.att.length < (oldV.att || []).length) return false;
        if (newV.res && !TVR.includes(newV.res)) return false;
        if (newV.rt !== undefined && !(Number.isInteger(newV.rt) && newV.rt >= 0 && newV.rt <= 5)) return false;
        if (newV.fa !== undefined && !(typeof newV.fa === 'number' && newV.fa >= 0 && newV.fa < 1e10)) return false;
        if (!str(newV.note || '', 320) || !str(newV.nx || '', 20) || !str(newV.pd || '', 10)) return false;
        if (newV.iss && !(newV.iss.st === 'Open' && Object.keys(newV.iss).length === 1)) return false;
        return newV.att.every(a => a && str(a.d, 10) && str(a.t, 5) && str(a.out, 20) && str(a.note || '', 320));
      }
      if (MGR) {
        const sameBut = f => { const x = { ...oldV }, y = { ...newV }; delete x[f]; delete y[f]; const n = o => JSON.stringify(Object.keys(o).sort().map(q => [q, o[q]])); return n(x) === n(y); };
        if (oldV.st === 'Pending' && newV.who !== oldV.who && sameBut('who')) return str(newV.who, 20) && !!empRec(newV.who) && has(empRec(newV.who), 'Telecaller');
        if (oldV.iss && oldV.iss.st === 'Open' && sameBut('iss')) return !!newV.iss && newV.iss.st === 'Resolved' && newV.iss.rb === u.id && str(newV.iss.rn, 320) && str(newV.iss.rd, 10);
      }
      return false;
    }
    case 'tcc': {
      if (!MGP(u) || !newV || typeof newV.nm !== 'string' || newV.nm.length > 60 || !Array.isArray(newV.items) || newV.items.length > 600) return false;
      if (!oldV) return newV.st === 'Active' && newV.by === u.id && newV.items.every(i => i && typeof i.fid === 'string' && !!empRec(i.to));
      return JSON.stringify({ ...oldV, st: 0, cd: 0 }) === JSON.stringify({ ...newV, st: 0, cd: 0 }) && oldV.st === 'Active' && newV.st === 'Closed';
    }
    case 'tct': {
      if (!MGP(u) || !newV || newV.id !== k) return false;
      return ['cd', 'cc', 'em', 'hm'].every(f => Number.isInteger(newV[f]) && newV[f] >= 0 && newV[f] <= 1000) && (k === 'DEFAULT' || !!empRec(k));
    }
    case 'stx': {
      const okTy = ty => ty === 'Spare parts' ? (GMP(u) || PAYP(u) || has(u, 'Spare Parts Manager')) : ty === 'Vehicles' ? (GMP(u) || PAYP(u)) : false;
      if (!newV) return false;
      if (!oldV) return newV.st === 'Sent' && newV.by === u.id && okTy(newV.ty) && typeof newV.fr === 'string' && typeof newV.to === 'string' && newV.fr !== newV.to && Array.isArray(newV.lines) && newV.lines.length > 0 && newV.lines.length <= 40 && newV.lines.every(l => l && typeof l.id === 'string' && +l.q > 0);
      if (oldV.st !== 'Sent' || !okTy(oldV.ty)) return false;
      const keep = (o, f) => JSON.stringify({ ...o, st: 0, rb: 0, rd: 0, cb: 0, cd: 0, why: 0 }) === JSON.stringify({ ...f, st: 0, rb: 0, rd: 0, cb: 0, cd: 0, why: 0 });
      if (!keep(oldV, newV)) return false;
      if (newV.st === 'Received') return newV.rb === u.id && (oldV.by !== u.id || GMP(u));
      if (newV.st === 'Cancelled') return newV.cb === u.id && (oldV.by === u.id || GMP(u)) && typeof newV.why === 'string' && newV.why.length >= 3;
      return false;
    }
    case 'spm': return !oldV && !!newV && newV.by === u.id && (GMP(u) || PAYP(u) || has(u, 'Service Manager', 'Spare Parts Manager') || (has(u, 'Mechanic') && newV.ty === 'Out' && +newV.q < 0));
    case 'mr': {
      if (!oldV) {
        if (!newV || newV.emp !== u.id || !has(u, 'Salesman', 'Mechanic') || !['Pending Manager', 'Pending GM'].includes(newV.st)) return false;
        const all = allEmps();
        return newV.st === 'Pending Manager' || !all.some(x => (x.roles.includes('Sales Manager') || x.roles.includes('Telecaller Manager') || x.roles.includes('Service Manager')) && okSt(x) && teamIds(x.id, all).has(u.id));
      }
      if (!newV) return false;
      const FX = ['id', 'emp', 'new', 'prev', 'pd', 'rs', 'cd', 'mg'];
      if (!FX.every(f => JSON.stringify(oldV[f]) === JSON.stringify(newV[f]))) return false;
      const t = (a, b) => oldV.st === a && newV.st === b;
      if (has(u, 'Sales Manager', 'Service Manager') && oldV.emp !== u.id && teamIds(u.id, allEmps()).has(oldV.emp) && (t('Pending Manager', 'Pending GM') || t('Pending Manager', 'Rejected'))) return true;
      if (GMP(u) && oldV.emp !== u.id && (t('Pending GM', 'Approved') || t('Pending GM', 'Rejected'))) return true;
      return oldV.emp === u.id && t('Approved', 'Used');
    }
    case 'task': {
      const mgr = has(u, 'HR Manager', 'Service Manager', 'Head Accountant');
      const canAssign = to => !!empRec(to) && (to === u.id || GMP(u) || mgr || (SMonly(u) && teamIds(u.id, allEmps()).has(to)));
      if (!oldV) return !!newV && newV.by === u.id && canAssign(newV.to);
      if (!newV) return oldV.by === u.id || GMP(u);
      const FIX = ['title', 'desc', 'to', 'by', 'due', 'pri', 'ref', 'cd'], fixed = FIX.every(f => JSON.stringify(oldV[f]) === JSON.stringify(newV[f]));
      if (oldV.by === u.id || GMP(u)) return newV.by === oldV.by && (newV.to === oldV.to || canAssign(newV.to));
      if (oldV.to === u.id || (SMonly(u) && teamIds(u.id, allEmps()).has(oldV.to))) return fixed;
      return false;
    }
    case 'cfg': case 'lt': case 'hol': case 'attClose': return HRP(u);
    case 'tm': case 'im': case 'plans': case 'irate': case 'src': case 'walk': case 'vp': case 'vo': case 'lr': case 'dept': case 'ct': case 'pt': case 'fut': case 'pm': case 'tp': case 'tbm': return PMP(u);
    case 'br': case 'brm': case 'tg': case 'pts': case 'loc': case 'asg': return MGP(u) || (HRP(u) && (c === 'loc' || c === 'asg'));
    case 'bal': return HRP(u) || MGP(u);
    case 'pay': return HRP(u) || PAYP(u);
    case 'adv': return HRP(u) || PAYP(u);
    case 'att': return (self && (!oldV || oldV.emp === u.id)) || HRP(u) || MGP(u);
    case 'leaves': case 'claims':
      if (HRP(u) || MGP(u) || (c === 'claims' && PAYP(u))) return true;
      return self && (!oldV ? newV.st === 'Pending' : oldV.st === newV.st && oldV.emp === u.id) || (self && !newV && !!oldV && oldV.st === 'Pending');
    case 'scm': return GMP(u) || MGP(u) || has(u, 'Sales Manager');
    case 'sdf': {
      const ACCT = GMP(u) || PAYP(u);
      const r0 = q.get.get('enq', (newV || oldV || {}).id), en = r0 && r0.v ? JSON.parse(r0.v) : null;
      if (!en || !newV) return false;
      const mine = en.cur === u.id || GMP(u) || (SMonly(u) && teamIds(u.id, allEmps()).has(en.cur));
      const o = oldV || { bk: [], ex: null, pdi: null, rg: null, inv: '' };
      const J = x => JSON.stringify(x);
      {
        const ocl = o.cl || null, ncl = newV.cl || null;
        if (J(ocl) !== J(ncl)) {
          if (ncl && !ncl.ab) { if (!has(u, 'Sales Manager') || ncl.by !== u.id || ocl) return false; }
          else if (ncl && ncl.ab) { if (!GMP(u) || ncl.ab !== u.id || !ocl || ocl.ab || ncl.by !== ocl.by || ncl.by === u.id) return false; }
          else if (!GMP(u) || !ocl) return false;
        }
      }
      if (!oldV && (newV.bk || []).some(b => b.st !== 'Pending') && !ACCT) return false;
      if (ACCT) {
        const keep = (o.bk || []).every((b, i) => newV.bk[i] && newV.bk[i].amt === b.amt && newV.bk[i].by === b.by);
        return keep && (newV.bk || []).length >= (o.bk || []).length;
      }
      const RTL = has(u, 'Retail Manager', 'Retail Executive') && (en.fin === 'Yes' || !!newV.fn || !!o.fn), RTOR = has(u, 'RTO') && !!en.deliv;
      const RCL = has(u, 'Recovery Manager', 'Recovery Executive') && (en.fin === 'Yes' || !!newV.fn || !!o.fn);
      if (J(o.mm ?? null) !== J(newV.mm ?? null)) return false;
      if (J(o.al ?? null) !== J(newV.al ?? null)) return false;
      for (const f of ['mv', 'mvb', 'mvd', 'mvn', 'stk', 'stkErr']) if (J((o.ex || {})[f] ?? null) !== J((newV.ex || {})[f] ?? null)) return false;
      if (!mine && (RTL || RTOR || RCL)) {
        if (!['bk', 'ex', 'sc', 'inv', 'pdi', 'td', 'fb', 'mm', 'ac', 'rv'].every(f => J(o[f] ?? null) === J(newV[f] ?? null))) return false;
        const same = f => J(o[f] ?? null) === J(newV[f] ?? null);
        if (!RTOR && !(same('rg') && same('hs') && same('rcd'))) return false;
        const of2 = o.fn || null, nf2 = newV.fn || null;
        if (J(of2) !== J(nf2)) {
          if (!(RTL || RCL) || (of2 && of2.st === 'Disbursed')) return false;
          if (nf2 && (nf2.st === 'Disbursed' || nf2.disb || nf2.vo || nf2.dd || nf2.db)) return false;
          const dq1 = nf2 && nf2.dq;
          if (dq1 && (dq1.st !== 'Pending' || dq1.by !== u.id || !(+dq1.amt > 0)) && J(dq1) !== J(of2 && of2.dq)) return false;
          if (!RTL && J({ ...(of2 || {}), dq: 0 }) !== J({ ...(nf2 || {}), dq: 0 })) return false;
        }
        return true;
      }
      if (!mine && !has(u, 'Service Manager')) return false;
      // non-accounts staff: may add pending advances, and change exchange valuation, checklist, registration; never invoice link, adjustment or confirmed money
      if (J(o.bk || []) !== J((newV.bk || []).slice(0, (o.bk || []).length))) return false;
      if (!(newV.bk || []).slice((o.bk || []).length).every(b => b.st === 'Pending' && b.by === u.id && +b.amt > 0)) return false;
      if ((o.inv || '') !== (newV.inv || '')) return false;
      const of = o.fn || null, nf = newV.fn || null;
      if (J(of) !== J(nf)) {
        if (!mine) return false;
        if (of && of.st === 'Disbursed') return false;
        if (nf && (nf.st === 'Disbursed' || nf.disb || nf.vo || nf.dd || nf.db)) return false;
      }
      const osc = o.sc || [], nsc = newV.sc || [];
      if (J(osc) !== J(nsc)) {
        if (!mine) return false;
        const added = nsc.filter(x => !osc.some(y => J(y) === J(x)));
        for (const x of added) {
          const r1 = q.get.get('scm', x.sid), m = r1 && r1.v ? JSON.parse(r1.v) : null, d = new Date().toISOString().slice(0, 10);
          if (!m || m.st !== 'Active' || (m.fr && m.fr > d) || (m.to && m.to < d) || +m.amt !== +x.amt || x.by !== u.id) return false;
        }
        if (nsc.length < osc.length && (o.inv || '')) return false;
      }
      const ox = o.ex || null, nx = newV.ex || null;
      if (J(ox) !== J(nx)) {
        if (!mine) return false;
        if (nx && ox && J({ ...ox, st: 0, ab: 0, ad: 0 }) === J({ ...nx, st: 0, ab: 0, ad: 0 })) { if (!(SMonly(u) || GMP(u)) || nx.st !== 'Accepted' && nx.st !== 'Rejected') return false; }
        else if (nx && (nx.st !== 'Proposed' || nx.adj || (ox && ox.st === 'Accepted'))) return false;
      }
      return true;
    }
    case 'farmers': case 'enq': case 'fu': case 'appr': case 'vis': case 'plan': case 'refr': case 'ssp': case 'sspc': case 'inc': case 'cvh': case 'vc': case 'rr':
      return SALES(u) || HRP(u) || PAYP(u);
    default: return false;
  }
}

/* ---------- sessions ---------- */
function cookieOf(req) { const m = /(?:^|;\s*)ffs=([^;]+)/.exec(req.headers.cookie || ''); return m ? m[1] : ''; }
function sessionOf(req) {
  const t = cookieOf(req); if (!t) return null;
  const s = db.prepare('SELECT tok,uid,exp,must FROM sess WHERE tok=?').get(sha(t));
  if (!s || s.exp < Date.now()) return null;
  const e = empRec(s.uid); if (!e || !okSt(e)) return null;
  db.prepare('UPDATE sess SET exp=? WHERE tok=?').run(Date.now() + SESS_MS, s.tok);
  return { tok: s.tok, user: { id: e.id, name: e.name, roles: e.roles }, must: !!s.must };
}
function newSession(res, uid, must) {
  const t = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sess(tok,uid,exp,must) VALUES(?,?,?,?)').run(sha(t), uid, Date.now() + SESS_MS, must ? 1 : 0);
  res.setHeader('Set-Cookie', `ffs=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESS_MS / 1000}${SECURE ? '; Secure' : ''}`);
}

/* ---------- state building ---------- */
function buildState(u, view) {
  const S = {}, revs = {};
  const ensure = c => { revs[c] = revs[c] || {}; };
  for (const c of RECS) S[c] = []; for (const c of OBJS) S[c] = {};
  const rows = q.all.all();
  for (const r of rows) {
    const c = r.c; if (!known(c)) continue;
    let v = JSON.parse(r.v); v = view(c, r.k, v); if (v == null) continue;
    ensure(c); revs[c][r.k] = r.rev;
    if (RECS.has(c)) S[c].push(v); else if (OBJS.has(c)) S[c][r.k] = v; else S[c] = v;
  }
  S.audit.reverse(); // newest first, as the app expects
  return { S, revs };
}

/* ---------- http plumbing ---------- */
const IPHITS = new Map();
function limited(ip) { const now = Date.now(), a = (IPHITS.get(ip) || []).filter(t => now - t < 600e3); a.push(now); IPHITS.set(ip, a); return a.length > 40; }
function body(req) { return new Promise((res, rej) => { let n = 0; const ch = []; req.on('data', d => { n += d.length; if (n > MAXBODY) { rej(new Error('too large')); req.destroy(); } else ch.push(d); }); req.on('end', () => res(Buffer.concat(ch).toString('utf8'))); req.on('error', rej); }); }
const send = (res, code, obj, hdr) => { const b = typeof obj === 'string' ? obj : JSON.stringify(obj); res.writeHead(code, { 'Content-Type': typeof obj === 'string' ? 'text/plain; charset=utf-8' : 'application/json', 'Cache-Control': 'no-store', ...hdr }); res.end(b); };
const SEC = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', 'Permissions-Policy': 'camera=(self), geolocation=(self)' };

async function api(req, res, url) {
  const m = req.method, p = url.pathname, ip = req.socket.remoteAddress || '';
  if (p === '/api/ping') return send(res, 200, { ok: 1, app: 'ffdms' });
  if (m !== 'GET' && (req.headers['x-ff'] !== '1')) return send(res, 403, { err: 'bad request' });
  const raw = m === 'POST' ? await body(req) : '';
  let B = {}; if (raw && p !== '/api/photo') { try { B = JSON.parse(raw); } catch (e) { return send(res, 400, { err: 'bad json' }); } }

  if (p === '/api/boot') {
    const s = sessionOf(req), out = { app: 'ffdms', user: null };
    if (!s) return send(res, 200, out);
    out.user = { ...s.user, must: s.must };
    if (s.must) return send(res, 200, out);
    const fresh = meta('fresh', '0') === '1' && OWNER(s.user);
    out.fresh = fresh; const st = buildState(s.user, makeViewer(s.user)); out.S = st.S; out.revs = st.revs; out.rev = REV; out.ver = 1;
    return send(res, 200, out);
  }
  if (p === '/api/login' && m === 'POST') {
    if (limited(ip)) return send(res, 429, { err: 'Too many attempts. Wait a few minutes.' });
    const id = String(B.id || '').trim().toUpperCase(), pw = String(B.pw || ''), bad = 'Invalid Employee ID or password';
    if (!id || !pw) return send(res, 400, { err: 'Enter your Employee ID and password' });
    const e = empRec(id), c = db.prepare('SELECT * FROM cred WHERE id=?').get(id);
    if (c && c.locked > Date.now()) return send(res, 429, { err: 'Account locked after too many attempts. Try again in ' + Math.ceil((c.locked - Date.now()) / 6e4) + ' minute(s), or ask HR to reset it.' });
    const h = await scrypt(pw, c ? c.salt : 'x'.repeat(32));
    const ok = !!c && !!e && okSt(e) && crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(c.hash, 'hex'));
    if (!ok) {
      if (c) { const f = c.fails + 1; if (f >= LOCKN) { db.prepare('UPDATE cred SET fails=0,locked=? WHERE id=?').run(Date.now() + LOCKMS, id); audit(id, 'Login', 'Account', 'Locked after ' + LOCKN + ' failed attempts'); } else db.prepare('UPDATE cred SET fails=? WHERE id=?').run(f, id); }
      audit(id, 'Login failed', id, 'Wrong password or inactive account'); return send(res, 401, { err: bad });
    }
    db.prepare('UPDATE cred SET fails=0,locked=0 WHERE id=?').run(id);
    newSession(res, id, !!c.must); audit(id, 'Login', id, 'Signed in');
    return send(res, 200, { ok: 1, must: !!c.must });
  }
  const s = sessionOf(req);
  if (p === '/api/logout' && m === 'POST') { if (s) { db.prepare('DELETE FROM sess WHERE tok=?').run(s.tok); audit(s.user.id, 'Logout', s.user.id, B.auto ? 'Automatic' : 'Signed out'); } res.setHeader('Set-Cookie', 'ffs=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'); return send(res, 200, { ok: 1 }); }
  if (!s) return send(res, 401, { err: 'login' });
  const u = s.user;
  if (p === '/api/password' && m === 'POST') {
    const c = db.prepare('SELECT * FROM cred WHERE id=?').get(u.id), nw = String(B.nw || '');
    if (!s.must) { const h = await scrypt(String(B.old || ''), c.salt); if (!crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(c.hash, 'hex'))) return send(res, 400, { err: 'Current password is wrong' }); }
    const bad = pwBad(nw, u.id); if (bad) return send(res, 400, { err: bad });
    await setPw(u.id, nw, false); db.prepare('UPDATE sess SET must=0 WHERE tok=?').run(s.tok); audit(u.id, 'Password', u.id, s.must ? 'Password set' : 'Changed');
    return send(res, 200, { ok: 1 });
  }
  if (s.must) return send(res, 403, { err: 'Set a new password first' });
  if (p === '/api/admin/reset' && m === 'POST') {
    if (!HRP(u)) return send(res, 403, { err: 'Not allowed' });
    const id = String(B.id || ''), e = empRec(id); if (!e) return send(res, 404, { err: 'No such employee' });
    if (id === u.id) return send(res, 400, { err: 'Use Change password for your own account' });
    if (id !== u.id && OWNER(e) && !OWNER(u)) return send(res, 403, { err: 'Only the Owner can reset the Owner password' });
    const t = tempPw(); await setPw(id, t, true); db.prepare('DELETE FROM sess WHERE uid=?').run(id);
    audit(u.id, 'Password', id, B.isNew ? 'Initial temporary password issued' : 'Reset by ' + u.id);
    return send(res, 200, { ok: 1, pw: t });
  }
  if (p === '/api/admin/rename' && m === 'POST') { // change an employee ID everywhere (records, keys, login, sessions)
    if (!HRP(u)) return send(res, 403, { err: 'Not allowed' });
    const from = String(B.from || ''), to = String(B.to || '').trim(), e = empRec(from);
    if (!e) return send(res, 404, { err: 'No such employee' });
    if (!/^[A-Za-z0-9_-]{2,15}$/.test(to)) return send(res, 400, { err: 'ID can have letters, digits, - and _ only (2 to 15 characters)' });
    if (from === u.id) return send(res, 400, { err: 'You cannot change the ID of the account you are signed in with' });
    if (OWNER(e) && !OWNER(u)) return send(res, 403, { err: 'Only the Owner can change the Owner ID' });
    if (allEmps().some(x => x.id.toLowerCase() === to.toLowerCase())) return send(res, 409, { err: 'That ID is already used by another employee' });
    const rw = x => typeof x === 'string' ? (x === from ? to : x) : Array.isArray(x) ? x.map(rw) : x && typeof x === 'object' ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k === from ? to : k.startsWith(from + '|') ? to + k.slice(from.length) : k, rw(v)])) : x;
    const n = tx(() => {
      let cnt = 0;
      for (const r of db.prepare('SELECT c,k,v FROM rec WHERE v IS NOT NULL').all()) {
        const nv = JSON.stringify(rw(JSON.parse(r.v))), nk = r.k === from ? to : r.k.startsWith(from + '|') ? to + r.k.slice(from.length) : r.k;
        if (nv === r.v && nk === r.k) continue;
        if (nk !== r.k) putRec(r.c, r.k, null, u.id);
        putRec(r.c, nk, JSON.parse(nv), u.id); cnt++;
      }
      db.prepare('UPDATE cred SET id=? WHERE id=?').run(to, from);
      db.prepare('UPDATE sess SET uid=? WHERE uid=?').run(to, from);
      audit(u.id, 'Employee', to, 'Employee ID changed from ' + from + ' to ' + to);
      return cnt;
    });
    return send(res, 200, { ok: 1, changed: n });
  }
  if (p === '/api/nid' && m === 'POST') {
    const P = String(B.p || ''); if (!/^[A-Z]$/.test(P)) return send(res, 400, { err: 'bad prefix' });
    const n = tx(() => {
      let cur = +meta('seq' + P, 0);
      if (!cur) { const rows = db.prepare("SELECT k FROM rec WHERE k GLOB ?").all(P + '[0-9]*'); rows.forEach(r => { const x = +r.k.slice(1); if (x > cur) cur = x; }); }
      cur++; q.metaS.run('seq' + P, String(cur)); return cur;
    });
    return send(res, 200, { id: P + String(n).padStart(P === 'E' ? 3 : 4, '0') });
  }
  if (p === '/api/ops' && m === 'POST') {
    const ops = Array.isArray(B.ops) ? B.ops : []; if (ops.length > 5000) return send(res, 400, { err: 'too many changes at once' });
    const out = tx(() => ops.map(o => {
      try {
        const c = o.c, k = String(o.k);
        if (!known(c) || !k || k.length > 120) return { denied: 1 };
        const row = q.get.get(c, k), cur = row ? row.rev : 0, oldV = row && row.v ? JSON.parse(row.v) : null;
        let nv = o.v === undefined ? null : o.v;
        if (RECS.has(c) && nv != null && (typeof nv !== 'object' || Array.isArray(nv))) return { denied: 1 };
        const same = row && row.v != null && nv != null && row.v === JSON.stringify(nv), gone = row && row.v == null && nv == null;
        if (same || gone) return { ok: 1, rev: cur };
        if ((o.base | 0) !== cur && !(row && row.v == null && !(o.base | 0))) { const view = makeViewer(u); return { conflict: 1, rev: cur, v: oldV == null ? null : view(c, k, oldV) }; }
        if (!canWrite(u, c, k, oldV, nv)) return { denied: 1 };
        if (c === 'emp' && nv && (!nv.id || nv.id !== k || !Array.isArray(nv.roles))) return { denied: 1 };
        if (c === 'emp' && nv && nv.roles.length > 1 && nv.roles.some(r => r === 'Salesman' || r === 'Mechanic') && !(oldV && JSON.stringify([...oldV.roles].sort()) === JSON.stringify([...nv.roles].sort()))) return { denied: 1 }; // field staff hold no other role
        if (c === 'emp' && !nv) return { denied: 1 }; // people are never deleted, only deactivated
        const rv = putRec(c, k, nv, u.id);
        // an open quotation follows the customer to the new salesman; closed ones stay with the old one
        if (c === 'farmers' && nv && oldV && nv.cur && nv.cur !== oldV.cur) {
          const td = tnow().slice(0, 10);
          q.byc.all('qt').forEach(r => { const x = JSON.parse(r.v); if (x.fid === k && x.st === 'Given' && x.vu >= td && x.sm !== nv.cur) { x.sm = nv.cur; putRec('qt', r.k, x, u.id); } });
        }
        return { ok: 1, rev: rv };
      } catch (e) { return { denied: 1 }; }
    }));
    return send(res, 200, { res: out, rev: REV });
  }
  if (p === '/api/changes' && m === 'GET') {
    const since = +url.searchParams.get('since') || 0, view = makeViewer(u), out = [];
    for (const r of q.since.all(since)) {
      if (!known(r.c)) continue;
      const v = r.v == null ? null : view(r.c, r.k, JSON.parse(r.v));
      out.push({ c: r.c, k: r.k, v, rev: r.rev, hide: r.v != null && v == null });
    }
    return send(res, 200, { rev: REV, ch: out });
  }
  if (p === '/api/init' && m === 'POST') { if (!OWNER(u) || meta('fresh', '0') !== '1') return send(res, 403, { err: 'Not allowed' }); q.metaS.run('fresh', '0'); audit(u.id, 'Setup', 'System', 'Initial data created'); return send(res, 200, { ok: 1 }); }
  if (p === '/api/photo' && m === 'POST') {
    const id = String(url.searchParams.get('id') || ''); if (!/^ffp_[A-Za-z0-9_.-]{1,80}$/.test(id) || !/^data:(image\/(jpeg|png|webp)|application\/pdf);base64,[A-Za-z0-9+/=]+$/.test(raw) || raw.length > 4e6) return send(res, 400, { err: 'bad photo' });
    db.prepare('INSERT INTO photo(id,data,uid,ts) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING').run(id, raw, u.id, tnow()); return send(res, 200, { ok: 1 });
  }
  if (p === '/api/photo' && m === 'GET') { const r = db.prepare('SELECT data FROM photo WHERE id=?').get(String(url.searchParams.get('id') || '')); return r ? send(res, 200, r.data) : send(res, 404, 'none'); }
  if (p === '/api/export' && m === 'GET') {
    if (!OWNER(u)) return send(res, 403, { err: 'Not allowed' });
    const S = {}; for (const r of q.all.all()) { if (!known(r.c)) continue; const v = JSON.parse(r.v); if (RECS.has(r.c)) (S[r.c] = S[r.c] || []).push(v); else if (OBJS.has(r.c)) (S[r.c] = S[r.c] || {})[r.k] = v; else S[r.c] = v; }
    audit(u.id, 'Export', 'System', 'Full data export');
    return send(res, 200, { exported: tnow(), S }, { 'Content-Disposition': 'attachment; filename="ffdms-export-' + tnow().slice(0, 10) + '.json"' });
  }
  return send(res, 404, { err: 'not found' });
}

const INDEX = path.join(__dirname, 'public', 'index.html');
const server = http.createServer(async (req, res) => {
  for (const [k, v] of Object.entries(SEC)) res.setHeader(k, v);
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname === '/health') return send(res, 200, { ok: 1 });
    if (url.pathname === '/sw.js') { res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-cache', 'Service-Worker-Allowed': '/' }); return res.end(SW_JS); }
    if (url.pathname === '/' || url.pathname === '/index.html') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(fs.readFileSync(INDEX)); }
    send(res, 404, 'Not found');
  } catch (e) { console.error(e); try { send(res, 500, { err: 'server error' }); } catch (x) {} }
});

/* ---------- offline copy of the app (service worker). The page holds no user data, so it is safe to keep. ---------- */
const SW_JS = `const C='ffdms-shell-v1';
self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.add(new Request('/',{cache:'reload'}))).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET')return;const u=new URL(r.url);if(u.origin!==location.origin||u.pathname.startsWith('/api/'))return;
if(r.mode==='navigate'||u.pathname==='/'||u.pathname==='/index.html'){e.respondWith(fetch(r).then(res=>{if(res.ok){const cp=res.clone();caches.open(C).then(c=>c.put('/',cp))}return res}).catch(()=>caches.match('/').then(m=>m||new Response('Offline',{status:503}))))}});`;

/* ---------- first start, backups, cleanup ---------- */
function fixAuditKeys() { // repair: earlier versions stored audit rows under a key different from their own id
  const bad = db.prepare("SELECT k,v FROM rec WHERE c='audit' AND v IS NOT NULL").all().filter(r => { try { return JSON.parse(r.v).i !== r.k; } catch (e) { return false; } });
  if (bad.length) tx(() => bad.forEach(r => { const v = JSON.parse(r.v); putRec('audit', r.k, null, null); putRec('audit', v.i, v, v.u); }));
}
fixAuditKeys();
function migRoles() { // role names changed: Salesperson > Salesman, Accounts Manager > Head Accountant, Accounts Executive > Accountant
  const RN = { 'Salesperson': 'Salesman', 'Accounts Manager': 'Head Accountant', 'Accounts Executive': 'Accountant' };
  const rows = db.prepare("SELECT k,v FROM rec WHERE c='emp' AND v IS NOT NULL").all().filter(r => { try { return (JSON.parse(r.v).roles || []).some(x => RN[x]); } catch (e) { return false; } });
  if (rows.length) tx(() => rows.forEach(r => { const v = JSON.parse(r.v); v.roles = [...new Set(v.roles.map(x => RN[x] || x))]; putRec('emp', r.k, v, 'E001'); }));
}
migRoles();
function firstStart() {
  if (db.prepare("SELECT COUNT(*) n FROM rec WHERE c='emp'").get().n) return;
  const pw = tempPw();
  tx(() => { putRec('emp', 'E001', { id: 'E001', name: 'Owner', roles: ['Owner'], dept: 'Management', st: 'Active', basic: 0, hra: 0, al: 0, pf: 0, esic: 0, uan: '', join: tnow().slice(0, 10) }, 'E001'); q.metaS.run('fresh', '1'); });
  setPw('E001', pw, true).then(() => {
    const msg = `\n==============================================\n First start: Owner login created\n   Employee ID : E001\n   Password    : ${pw}\n You must set a new password at first sign-in.\n==============================================\n`;
    console.log(msg); fs.writeFileSync(path.join(DATA, 'FIRST_LOGIN.txt'), msg + '\nDelete this file after you sign in.\n');
  });
}
function backup() {
  try {
    const f = path.join(DATA, 'backups', 'ffdms-' + tnow().slice(0, 10) + '.db');
    if (!fs.existsSync(f)) { db.exec(`VACUUM INTO '${f.replace(/'/g, "''")}'`); }
    const old = fs.readdirSync(path.join(DATA, 'backups')).filter(x => x.endsWith('.db')).sort().slice(0, -14); old.forEach(x => fs.unlinkSync(path.join(DATA, 'backups', x)));
  } catch (e) { console.error('backup failed', e.message); }
}
firstStart(); backup();
setInterval(() => { backup(); db.prepare('DELETE FROM sess WHERE exp<?').run(Date.now()); }, 3600e3).unref();
if (require.main === module) server.listen(PORT, HOST, () => console.log(`Farmer First DMS running on http://localhost:${PORT}  (data: ${DATA})`));
module.exports = { server, db };
