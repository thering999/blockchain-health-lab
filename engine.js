/* Thai Health Chain — แกนจำลอง API gateway + FHIR store + ledger (ข้อมูลสมมติทั้งหมด)
   ใช้ร่วมกันทั้งในเบราว์เซอร์ (index.html) และ server.js; พอร์ตจาก gateway/ และ ehr-chaincode/ ในชุดโค้ดหนังสือ */
(function (root) {
'use strict';
const enc = new TextEncoder();
const hex = (u8) => [...u8].map((x) => x.toString(16).padStart(2, '0')).join('');

// ---- SHA-256 สำรอง (กรณีเบราว์เซอร์ไม่มี crypto.subtle เช่น เปิดผ่าน http ที่ไม่ใช่ localhost)
const K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256bytes(m) {
  const l = m.length, n = ((l + 9 + 63) >> 6) << 6, b = new Uint8Array(n);
  b.set(m); b[l] = 0x80;
  const dv = new DataView(b.buffer); dv.setUint32(n - 4, (l * 8) >>> 0); dv.setUint32(n - 8, Math.floor((l * 8) / 4294967296));
  let h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const w = new Uint32Array(64), r = (x, s) => (x >>> s) | (x << (32 - s));
  for (let o = 0; o < n; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) { const a = r(w[i-15],7)^r(w[i-15],18)^(w[i-15]>>>3), c = r(w[i-2],17)^r(w[i-2],19)^(w[i-2]>>>10); w[i] = (w[i-16]+a+w[i-7]+c) >>> 0; }
    let [a,bb,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (r(e,6)^r(e,11)^r(e,25)) + ((e&f)^(~e&g)) + K[i] + w[i]) >>> 0;
      const t2 = ((r(a,2)^r(a,13)^r(a,22)) + ((a&bb)^(a&c)^(bb&c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = bb; bb = a; a = (t1 + t2) >>> 0;
    }
    h = [a,bb,c,d,e,f,g,hh].map((v, i) => (h[i] + v) >>> 0);
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer); h.forEach((v, i) => ov.setUint32(i * 4, v)); return out;
}
const hasSubtle = () => !!(globalThis.crypto && globalThis.crypto.subtle);
async function sha256(s) {
  if (hasSubtle()) return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s))));
  return hex(sha256bytes(enc.encode(s)));
}
async function hmac(key, msg) {
  if (hasSubtle()) {
    const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg))));
  }
  let k = enc.encode(key); const ip = new Uint8Array(64).fill(0x36), op = new Uint8Array(64).fill(0x5c);
  k.forEach((v, i) => { ip[i] ^= v; op[i] ^= v; });
  const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
  return hex(sha256bytes(cat(op, sha256bytes(cat(ip, enc.encode(msg))))));
}

// ---- ฟังก์ชันด้านความปลอดภัย (เหมือน gateway/src/crypto.js)
function isValidThaiId(id) {
  if (typeof id !== 'string' || !/^\d{13}$/.test(id)) return false;
  let s = 0; for (let i = 0; i < 12; i++) s += Number(id[i]) * (13 - i);
  return (11 - (s % 11)) % 10 === Number(id[12]);
}
const PEPPER = 'demo-pepper-for-classroom-only-change-me-0001';
const fail = (message, status) => Object.assign(new Error(message), { status });
async function patientRef(thaiId) {
  if (!isValidThaiId(thaiId)) throw fail('เลขบัตรประชาชนไม่ถูกต้อง', 400);
  return 'P-' + (await hmac(PEPPER, thaiId));
}
function canonicalize(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonicalize).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonicalize(v[k])).join(',') + '}';
}
async function fhirHash(res) { const { meta, ...rest } = res; return sha256(canonicalize(rest)); }

const PURPOSES = ['TREATMENT', 'REFERRAL', 'CLAIM', 'RESEARCH'];
const THAI_ID_LIKE = /(?<![0-9A-Za-z])\d{13}(?![0-9A-Za-z])/;
const HEX64 = /^[a-f0-9]{64}$/;
const GW_TYPES = ['Observation','Condition','MedicationRequest','DiagnosticReport','Immunization','AllergyIntolerance','Encounter','Procedure','DocumentReference'];
const FHIR_TYPES = ['Patient', ...GW_TYPES];
const rand8 = () => Math.random().toString(16).slice(2, 10).padEnd(8, '0');
const outcome = (code, diag) => ({ resourceType: 'OperationOutcome', issue: (Array.isArray(diag) ? diag : [diag]).map((d) => ({ severity: 'error', code, diagnostics: d })) });

function seed() {
  const m = (v) => ({ versionId: String(v), lastUpdated: '2026-10-01T09:00:00+07:00' });
  const pts = [
    ['pt-001', 'สายใจ', 'ฝึกหัด', 'female', '1956-10-15', '99001', 7],
    ['pt-002', 'ปิยะ', 'สมมติ', 'male', '1966-10-21', '99001', 8.5],
    ['pt-003', 'กาญจนา', 'ทดลอง', 'female', '1950-06-18', '99001', 10],
  ];
  const out = [];
  pts.forEach(([id, g, f, sex, bd, org, a1c], i) => {
    out.push({ resourceType: 'Patient', id, meta: m(1), name: [{ given: [g], family: f, text: g + ' ' + f }], gender: sex, birthDate: bd, managingOrganization: { reference: 'Organization/org-' + org } });
    out.push({ resourceType: 'Observation', id: 'obs-00' + (i + 1), meta: m(1), status: 'final', category: [{ coding: [{ system: 'http://terminology.hl7.org/CodeSystem/observation-category', code: 'laboratory' }] }], code: { coding: [{ system: 'http://loinc.org', code: '4548-4', display: 'Hemoglobin A1c' }], text: 'HbA1c' }, subject: { reference: 'Patient/' + id }, effectiveDateTime: '2026-10-01', valueQuantity: { value: a1c, unit: '%', system: 'http://unitsofmeasure.org', code: '%' } });
  });
  return out;
}

function createEngine() {
  let S;
  const reset = async () => {
    S = { fhir: new Map(), n: { Patient: 3, Observation: 3 }, chain: [], records: new Map(), consents: new Map(), logs: [], batches: new Map(), events: [], replicaTip: null };
    seed().forEach((r) => S.fhir.set(r.resourceType + '/' + r.id, r));
    await appendBlock('Org1MSP', 'Genesis', ['thai-health-chain demo']);
  };
  const blockBody = (b) => canonicalize({ index: b.index, time: b.time, msp: b.msp, fn: b.fn, args: b.args, prevHash: b.prevHash });
  async function appendBlock(msp, fn, args) {
    const prev = S.chain[S.chain.length - 1];
    const b = { index: S.chain.length, time: new Date().toISOString(), msp, fn, args, prevHash: prev ? prev.hash : '0'.repeat(64) };
    b.hash = await sha256(blockBody(b));
    S.chain.push(b); S.replicaTip = b.hash; return b;
  }
  async function verifyChain() {
    const rows = []; let broken = -1, prevComputed = null;
    for (const b of S.chain) {
      const computed = await sha256(blockBody(b));
      const selfOk = computed === b.hash;
      const linkOk = b.index === 0 || b.prevHash === prevComputed;
      if (broken < 0 && (!selfOk || !linkOk)) broken = b.index;
      rows.push({ index: b.index, selfOk, linkOk, computed });
      prevComputed = computed;
    }
    const tip = S.chain[S.chain.length - 1].hash;
    return { valid: broken < 0, brokenAt: broken, rows, tip, replicaTip: S.replicaTip, matchesReplica: tip === S.replicaTip && broken < 0 };
  }
  async function rewriteChain() {
    let prev = '0'.repeat(64);
    for (const b of S.chain) { b.prevHash = prev; b.hash = await sha256(blockBody(b)); prev = b.hash; }
  }
  const noPII = (...vs) => vs.forEach((v) => { if (THAI_ID_LIKE.test(String(v))) throw fail('พบตัวเลข 13 หลัก ห้ามส่งเลขบัตรประชาชนขึ้นเชน ให้ใช้ patientRef แทน', 400); });
  const purpose = (p) => { if (!PURPOSES.includes(p)) throw fail('purpose ต้องเป็นหนึ่งใน ' + PURPOSES.join(', '), 400); return p; };

  // ---- ธุรกรรมแบบ chaincode: โยน error = ไม่เขียนอะไร
  async function submit(msp, fn, a) {
    const now = new Date().toISOString();
    if (fn === 'RegisterRecord') {
      const [recordId, ref, hospcode, rtype, docHash] = a; noPII(recordId, ref);
      if (!/^\d{5}$/.test(hospcode)) throw fail('hospcode ต้องเป็นรหัสสถานพยาบาล 5 หลัก', 400);
      if (!HEX64.test(docHash)) throw fail('docHash ต้องเป็น SHA-256 แบบ hex 64 ตัว', 400);
      if (S.records.has(recordId)) throw fail('มีเอกสาร ' + recordId + ' อยู่แล้ว', 400);
      S.records.set(recordId, { recordId, patientRef: ref, hospcode, resourceType: rtype, docHash, createdBy: msp, createdAt: now });
    } else if (fn === 'GrantConsent') {
      const [consentId, ref, grantee, p, scopeJson, exp] = a; noPII(consentId, ref); purpose(p);
      const scope = JSON.parse(scopeJson);
      if (!Array.isArray(scope) || !scope.length) throw fail('scope ต้องเป็น JSON array ของชนิด FHIR resource', 400);
      if (Number.isNaN(Date.parse(exp))) throw fail('expiresAt ต้องเป็นวันที่ ISO 8601', 400);
      if (new Date(exp).toISOString() <= now) throw fail('expiresAt ต้องอยู่ในอนาคต', 400);
      if (S.consents.has(consentId)) throw fail('มี consent ' + consentId + ' อยู่แล้ว', 403);
      S.consents.set(consentId, { consentId, patientRef: ref, granteeMSP: grantee, purpose: p, scope, expiresAt: new Date(exp).toISOString(), status: 'ACTIVE', grantedAt: now });
    } else if (fn === 'RevokeConsent') {
      const [ref, cid] = a; const c = S.consents.get(cid);
      if (!c || c.patientRef !== ref) throw fail('ไม่พบ consent', 404);
      c.status = 'REVOKED';
    } else if (fn === 'AuthorizeAccess') {
      const [ref, rid, actor, p, bg, reason] = a; noPII(actor); purpose(p);
      const rec = S.records.get(rid);
      if (!rec || rec.patientRef !== ref) throw fail('ไม่พบเอกสาร', 404);
      const isBG = bg === 'true'; let used = msp === rec.createdBy ? 'OWNER' : 'NONE';
      if (isBG && (!reason || reason.trim().length < 10)) throw fail('การเข้าถึงฉุกเฉินต้องระบุเหตุผลอย่างน้อย 10 ตัวอักษร', 400);
      if (used === 'NONE' && !isBG) {
        const ok = [...S.consents.values()].find((c) => c.patientRef === ref && c.status === 'ACTIVE' && c.granteeMSP === msp && c.purpose === p && c.expiresAt > now && c.scope.includes(rec.resourceType));
        if (!ok) throw fail('ไม่มี consent ที่ใช้ได้สำหรับการเข้าถึงนี้', 403);
        used = ok.consentId;
      }
      if (isBG && used === 'NONE') used = 'BREAK_GLASS';
      S.logs.push({ recordId: rid, actorId: actor, actorMSP: msp, purpose: p, consentId: used, breakGlass: isBG, reason: reason || '', txTimestamp: now });
      if (isBG) S.events.push({ name: 'BreakGlass', time: now, text: 'แจ้งผู้ป่วย: มีการเปิดเวชระเบียนฉุกเฉิน ' + rid + ' โดย ' + msp + ' เหตุผล: ' + reason });
      await appendBlock(msp, fn, a); return rec.docHash;
    } else if (fn === 'AnchorBatch') {
      const [h, per, root, cnt] = a;
      if (!/^\d{5}$/.test(h)) throw fail('hospcode ต้องเป็นรหัสสถานพยาบาล 5 หลัก', 400);
      if (!/^\d{4}-\d{2}$/.test(per)) throw fail('period ต้องเป็นรูปแบบ YYYY-MM', 400);
      if (!HEX64.test(root)) throw fail('merkleRoot ต้องเป็น SHA-256 hex', 400);
      if (S.batches.has(h + '/' + per)) throw fail('งวดนี้ถูก anchor แล้ว ส่งซ้ำต้องใช้งวดแก้ไข', 400);
      S.batches.set(h + '/' + per, { hospcode: h, period: per, merkleRoot: root, fileCount: Number(cnt), anchoredBy: msp, anchoredAt: now });
    } else throw fail('ไม่รู้จักฟังก์ชัน ' + fn, 500);
    await appendBlock(msp, fn, a);
  }

  // ---- FHIR store
  const stamp = (r, ver) => ({ ...r, meta: { versionId: String(ver), lastUpdated: new Date().toISOString() } });
  function validate(r) {
    const e = [];
    if (r.resourceType === 'Patient') {
      if (!Array.isArray(r.name) || !r.name.length || !(r.name[0].family || r.name[0].text)) e.push('Patient.name ต้องมีอย่างน้อย 1 ชื่อ (family หรือ text)');
      if (r.gender && !['male', 'female', 'other', 'unknown'].includes(r.gender)) e.push('Patient.gender ต้องเป็น male | female | other | unknown');
      if (r.birthDate && !/^\d{4}(-\d{2}(-\d{2})?)?$/.test(r.birthDate)) e.push('Patient.birthDate ต้องเป็นรูปแบบ YYYY-MM-DD');
    }
    if (r.resourceType === 'Observation') {
      if (!['registered', 'preliminary', 'final', 'amended', 'cancelled'].includes(r.status)) e.push('Observation.status ต้องมี และเป็น registered | preliminary | final | amended | cancelled');
      if (!r.code || !(r.code.coding || r.code.text)) e.push('Observation.code ต้องมี (ระบุรหัส LOINC ใน code.coding)');
      if (!r.subject || !(r.subject.reference || r.subject.identifier)) e.push('Observation.subject ต้องมี เช่น {"reference":"Patient/pt-001"}');
      if (r.subject && r.subject.reference && /^Patient\//.test(r.subject.reference) && !S.fhir.has(r.subject.reference)) e.push('Observation.subject อ้างถึง ' + r.subject.reference + ' ซึ่งไม่มีใน FHIR server');
    }
    return e;
  }

  const hdr = (h = {}) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
  const ok = (status, body, headers) => ({ status, body, headers: headers || {} });

  async function route(method, path, q, h, body) {
    const seg = path.split('/').filter(Boolean); const org = h['x-org'] || 'Org1MSP';
    const needBody = () => { if (body === undefined || body === null || body === '') throw fail('ต้องมี body (JSON)', 400); };
    if (method === 'GET' && path === '/health') return ok(200, { ok: true, mode: 'mock (จำลองในเบราว์เซอร์/Node)', time: new Date().toISOString() });
    if (method === 'POST' && path === '/admin/reset') { await reset(); return ok(200, { reset: true }); }
    if (seg[0] === 'fhir') {
      if (method === 'GET' && seg[1] === 'metadata') return ok(200, { resourceType: 'CapabilityStatement', fhirVersion: '4.0.1', status: 'active', format: ['json'], rest: [{ mode: 'server', resource: FHIR_TYPES.map((t) => ({ type: t, interaction: [{ code: 'read' }, { code: 'create' }, { code: 'update' }, { code: 'search-type' }] })) }] });
      const type = seg[1];
      if (!FHIR_TYPES.includes(type)) return ok(404, outcome('not-found', 'ไม่รู้จัก resource type "' + type + '" ใน /fhir'));
      if (method === 'GET' && seg.length === 3) { const r = S.fhir.get(type + '/' + seg[2]); return r ? ok(200, r, { 'content-type': 'application/fhir+json' }) : ok(404, outcome('not-found', type + '/' + seg[2] + ' ไม่มีใน FHIR server')); }
      if (method === 'GET' && seg.length === 2) {
        let list = [...S.fhir.values()].filter((r) => r.resourceType === type);
        if (q.patient) list = list.filter((r) => r.subject && r.subject.reference === 'Patient/' + q.patient);
        if (q.code) list = list.filter((r) => r.code && JSON.stringify(r.code).includes(q.code));
        if (q.name) list = list.filter((r) => JSON.stringify(r.name || '').includes(q.name));
        return ok(200, { resourceType: 'Bundle', type: 'searchset', total: list.length, entry: list.map((r) => ({ fullUrl: '/fhir/' + type + '/' + r.id, resource: r })) });
      }
      if (method === 'POST' && seg.length === 2) {
        needBody(); if (body.resourceType !== type) return ok(400, outcome('invalid', 'resourceType ใน body ("' + body.resourceType + '") ไม่ตรงกับ URL ("' + type + '")'));
        const errs = validate(body); if (errs.length) return ok(422, outcome('required', errs));
        const id = type.toLowerCase().slice(0, 3) + '-' + String(++S.n[type] || (S.n[type] = 1)).padStart(3, '0');
        const r = stamp({ ...body, id }, 1); S.fhir.set(type + '/' + id, r);
        return ok(201, r, { location: '/fhir/' + type + '/' + id + '/_history/1', 'content-type': 'application/fhir+json' });
      }
      if (method === 'PUT' && seg.length === 3) {
        needBody(); if (body.resourceType !== type) return ok(400, outcome('invalid', 'resourceType ใน body ไม่ตรงกับ URL'));
        if (body.id !== seg[2]) return ok(400, outcome('invalid', 'body.id ต้องตรงกับ id ใน URL (' + seg[2] + ')'));
        const errs = validate(body); if (errs.length) return ok(422, outcome('required', errs));
        const old = S.fhir.get(type + '/' + seg[2]); const r = stamp(body, old ? Number(old.meta.versionId) + 1 : 1); S.fhir.set(type + '/' + seg[2], r);
        return ok(old ? 200 : 201, r);
      }
      return ok(405, outcome('not-supported', method + ' ' + path + ' ไม่รองรับ'));
    }
    // ---- gateway เชื่อม FHIR กับบล็อกเชน
    if (method === 'POST' && path === '/records') {
      needBody(); const { thaiId, hospcode, resource } = body;
      if (!resource || !GW_TYPES.includes(resource.resourceType)) throw fail('resourceType ต้องเป็นหนึ่งใน ' + GW_TYPES.join(', '), 400);
      const ref = await patientRef(thaiId);
      const id = resource.id || resource.resourceType.slice(0, 3).toUpperCase() + '-' + rand8();
      const doc = { ...resource, id, subject: { identifier: { system: 'urn:thai-health-chain:patientRef', value: ref } } };
      const stored = stamp(doc, 1); const docHash = await fhirHash(stored);
      await submit(org, 'RegisterRecord', [id, ref, hospcode, doc.resourceType, docHash]); S.fhir.set(doc.resourceType + '/' + id, stored);
      return ok(201, { recordId: id, patientRef: ref, docHash });
    }
    if (method === 'POST' && path === '/consents') {
      needBody(); const { thaiId, granteeMSP, purpose: p, scope, expiresAt } = body; const ref = await patientRef(thaiId);
      const consentId = body.consentId || 'C-' + rand8();
      await submit(org, 'GrantConsent', [consentId, ref, granteeMSP, p, JSON.stringify(scope || []), expiresAt]);
      return ok(201, { consentId, patientRef: ref });
    }
    if (method === 'DELETE' && seg[0] === 'consents' && seg.length === 3) { await submit(org, 'RevokeConsent', [seg[1], seg[2]]); return ok(200, { revoked: seg[2] }); }
    if (method === 'GET' && seg[0] === 'patients' && seg[2] === 'consents') return ok(200, [...S.consents.values()].filter((c) => c.patientRef === seg[1]));
    if (method === 'GET' && seg[0] === 'patients' && seg[2] === 'records') return ok(200, [...S.records.values()].filter((r) => r.patientRef === seg[1]));
    if (method === 'GET' && seg[0] === 'records' && seg[2] === 'audit') return ok(200, S.logs.filter((l) => l.recordId === seg[1]));
    if (method === 'GET' && seg[0] === 'records' && seg.length === 2) {
      const { patientRef: ref, type, purpose: p = 'TREATMENT', breakGlass = 'false', reason = '' } = q;
      if (!ref || !type) throw fail('ต้องระบุ query patientRef และ type', 400);
      const chainHash = await submit(org, 'AuthorizeAccess', [ref, seg[1], h['x-actor'] || 'unknown', p, breakGlass, reason]);
      const res = S.fhir.get(type + '/' + seg[1]); if (!res) throw fail('ไม่พบเอกสารใน FHIR server', 404);
      const actualHash = await fhirHash(res); const verified = actualHash === chainHash;
      return ok(verified ? 200 : 409, { verified, chainHash, actualHash, resource: verified ? res : undefined, warning: verified ? undefined : 'เอกสารใน FHIR server ไม่ตรงกับ hash บนเชน อาจถูกแก้ไขนอกระบบ' });
    }
    if (method === 'POST' && path === '/batch43') { needBody(); const b = body; await submit(org, 'AnchorBatch', [b.hospcode, b.period, b.merkleRoot, b.fileCount]); return ok(201, { hospcode: b.hospcode, period: b.period, merkleRoot: b.merkleRoot }); }
    if (method === 'GET' && seg[0] === 'batch43' && seg.length === 3) { const b = S.batches.get(seg[1] + '/' + seg[2]); if (!b) throw fail('ไม่พบงวดนี้', 404); return ok(200, b); }
    if (method === 'GET' && path === '/chain') return ok(200, S.chain);
    if (method === 'GET' && path === '/chain/verify') { const v = await verifyChain(); return ok(200, { valid: v.valid, brokenAt: v.brokenAt, blocks: S.chain.length, tip: v.tip, replicaTip: v.replicaTip, matchesReplica: v.matchesReplica }); }
    return ok(404, { error: 'ไม่พบ endpoint ' + method + ' ' + path });
  }

  async function request({ method = 'GET', url, headers = {}, body }) {
    const t0 = Date.now(); const h = hdr(headers);
    try {
      const u = new URL(url, 'http://localhost:3000'); const q = Object.fromEntries(u.searchParams);
      const m = method.toUpperCase(); let parsed = body;
      if (['POST', 'PUT', 'PATCH'].includes(m) && typeof body === 'string' && body.trim() !== '') {
        if (!/json/i.test(h['content-type'] || '')) return { ...ok(415, outcome('not-supported', 'Content-Type ต้องเป็น application/json หรือ application/fhir+json (ได้รับ: "' + (h['content-type'] || 'ไม่มี') + '")')), ms: Date.now() - t0 };
        try { parsed = JSON.parse(body); } catch (e) { return { ...ok(400, { error: 'JSON ไม่ถูกต้อง: ' + e.message }), ms: Date.now() - t0 }; }
      } else if (typeof body === 'string') parsed = body.trim() === '' ? undefined : parsed;
      const r = await route(m, u.pathname.replace(/\/+$/, '') || '/', q, h, parsed);
      return { ...r, body: r.body === undefined ? undefined : JSON.parse(JSON.stringify(r.body)), ms: Date.now() - t0 };
    } catch (e) {
      const msg = String(e.message || e); let status = e.status || 500;
      if (/consent|สิทธิ์|เจ้าของ/.test(msg)) status = 403; else if (/ไม่พบ/.test(msg)) status = 404;
      else if (/ต้อง|ไม่ถูกต้อง|ห้าม|มี .* อยู่แล้ว|anchor แล้ว/.test(msg)) status = e.status && e.status !== 500 ? e.status : 400;
      return { status, body: { error: msg }, headers: {}, ms: Date.now() - t0 };
    }
  }
  return { request, reset, verifyChain, rewriteChain, get state() { return S; }, sha256, canonicalize, blockBody };
}
const api = { createEngine, sha256, hmac, canonicalize, fhirHash, isValidThaiId };
if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.ThaiChain = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
