'use strict';
const functions = require('firebase-functions');
const admin = require('firebase-admin');
const crypto = require('crypto');

admin.initializeApp();
const db = admin.firestore();

function sha256(s) {
  return crypto.createHash('sha256').update(String(s)).digest();
}

async function loadCheckerKey() {
  const snap = await db.doc('config/checker').get();
  if (!snap.exists) return null;
  const data = snap.data() || {};
  return typeof data.key === 'string' && data.key.length > 0 ? data.key : null;
}

function hourId(d) {
  const p = (n) => String(n).padStart(2, '0');
  return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) + '-' + p(d.getUTCHours());
}

function dayId(d) {
  const p = (n) => String(n).padStart(2, '0');
  return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate());
}

async function handleCheck(body) {
  const { status, ms, http, key } = body || {};
  if (typeof key !== 'string' || key.length === 0) {
    return { httpStatus: 401, payload: { error: 'missing key' } };
  }
  const stored = await loadCheckerKey();
  if (!stored) {
    return { httpStatus: 500, payload: { error: 'checker not configured' } };
  }
  if (!crypto.timingSafeEqual(sha256(key), sha256(stored))) {
    return { httpStatus: 401, payload: { error: 'bad key' } };
  }
  if (status !== 'up' && status !== 'down') {
    return { httpStatus: 400, payload: { error: 'bad status' } };
  }
  const msNum = Number(ms);
  if (!Number.isFinite(msNum) || msNum < 0) {
    return { httpStatus: 400, payload: { error: 'bad ms' } };
  }
  const httpNum = Number.isInteger(http) ? http : 0;
  const msRounded = Math.round(msNum);
  const now = admin.firestore.Timestamp.now();
  const nowDate = now.toDate();
  await db.collection('checks').add({
    ts: now,
    status: status,
    ms: msRounded,
    http: httpNum,
  });
  let incidentId = null;
  let opened = false;
  let closed = false;
  await db.runTransaction(async (tx) => {
    const metaRef = db.doc('meta/current');
    const metaSnap = await tx.get(metaRef);
    const prev = metaSnap.exists ? metaSnap.data() : null;
    const prevStatus = prev && typeof prev.status === 'string' ? prev.status : 'unknown';
    const prevIncidentId = prev && typeof prev.incidentId === 'string' ? prev.incidentId : null;
    const openIncident = () => {
      const incRef = db.collection('incidents').doc();
      tx.set(incRef, {
        start: now,
        end: null,
        duration_minutes: null,
        cause: httpNum ? 'HTTP ' + httpNum : 'no response',
        resolved: false,
      });
      return incRef.id;
    };
    if (status === 'down' && prevStatus !== 'down') {
      incidentId = openIncident();
      opened = true;
    } else if (status === 'down' && prevStatus === 'down') {
      incidentId = prevIncidentId;
      if (!incidentId) {
        incidentId = openIncident();
        opened = true;
      }
    } else if (status === 'up' && prevStatus === 'down' && prevIncidentId) {
      const incRef = db.collection('incidents').doc(prevIncidentId);
      const incSnap = await tx.get(incRef);
      if (incSnap.exists) {
        const start = incSnap.data().start;
        const startMs = start && typeof start.toMillis === 'function'
          ? start.toMillis()
          : now.toMillis();
        const minutes = Math.round(((now.toMillis() - startMs) / 60000) * 10) / 10;
        tx.update(incRef, { end: now, duration_minutes: minutes, resolved: true });
        closed = true;
      }
      incidentId = null;
    } else {
      incidentId = null;
    }
    tx.set(metaRef, {
      status: status,
      ms: msRounded,
      http: httpNum,
      checkedAt: now,
      incidentId: incidentId,
    }, { merge: true });
  });
  const upInc = admin.firestore.FieldValue.increment(status === 'up' ? 1 : 0);
  const downInc = admin.firestore.FieldValue.increment(status === 'down' ? 1 : 0);
  const one = admin.firestore.FieldValue.increment(1);
  const msAdd = admin.firestore.FieldValue.increment(msRounded);
  const batch = db.batch();
  batch.set(db.doc('stats/hourly-' + hourId(nowDate)),
    { up: upInc, down: downInc, checks: one, totalMs: msAdd }, { merge: true });
  batch.set(db.doc('stats/daily-' + dayId(nowDate)),
    { up: upInc, down: downInc, checks: one, totalMs: msAdd }, { merge: true });
  await batch.commit();
  return {
    httpStatus: 200,
    payload: { ok: true, status: status, incident: incidentId, opened: opened, closed: closed },
  };
}

exports.recordCheck = functions.https.onRequest(async (req, res) => {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'POST only' });
  }
  try {
    const result = await handleCheck(req.body || {});
    return res.status(result.httpStatus).json(result.payload);
  } catch (err) {
    functions.logger.error('recordCheck failed', err);
    return res.status(500).json({ error: 'internal' });
  }
});

module.exports.handleCheck = handleCheck;
module.exports.hourId = hourId;
module.exports.dayId = dayId;
