'use strict';
/**
 * recordCheck — Namaazy status page ingestion (ONE function, Gen 1).
 *
 * Deploy: GCP Console > Cloud Functions > Gen 1, runtime Node.js 20,
 * trigger HTTP, "Allow unauthenticated invocations" ON (the function
 * validates its own key — see below), entry point: recordCheck.
 * Paste this file as index.js and the sibling package.json as-is.
 *
 * Why Gen 1: it runs on the Firebase FREE (Spark) plan. Gen 2 and
 * scheduled functions need Blaze (paid). This function makes no
 * outbound calls to non-Google services — it only talks to
 * Firestore through the Admin SDK, which is free on Spark.
 *
 * What it does, per POST { status, ms, http, key }:
 *   1. Validates `key` against the Firestore doc `config/checker`
 *      (read through the Admin SDK; the rules give nobody public
 *      read access to config/*). Comparison is done on SHA-256
 *      digests with timingSafeEqual, so the real key never leaks
 *      through timing.
 *   2. Writes one doc to `checks` (audit log of every ping).
 *   3. In a transaction on `meta/current`: flips the stored status.
 *      A newly observed down (from up, or from unknown on the very
 *      first check) opens an `incidents` doc; down -> up closes the
 *      open incident (end + duration_minutes + resolved: true).
 *   4. Increments the hourly + daily stat buckets used for the
 *      uptime % on the page (stats/hourly/YYYY-MM-DD-HH and
 *      stats/daily/YYYY-MM-DD). Increments are atomic, so a
 *      retried/duplicate check can never corrupt the counters.
 *
 * The checker (GitHub Actions, every 5 minutes) is the ONLY caller.
 * The status page never calls this function — it only READS
 * Firestore, which is public read-only.
 */

const functions = require('firebase-functions');
const admin = require('firebase-admin');
const crypto = require('crypto');

admin.initializeApp();
const db = admin.firestore();

/** SHA-256 digest of a string, as a Buffer (for timing-safe compare). */
function sha256(s) {
  return crypto.createHash('sha256').update(String(s)).digest();
}

/** The checker key, stored in Firestore at config/checker { key }. */
async function loadCheckerKey() {
  const snap = await db.doc('config/checker').get();
  if (!snap.exists) return null;
  const data = snap.data() || {};
  return typeof data.key === 'string' && data.key.length > 0 ? data.key : null;
}

/** UTC hour bucket id, e.g. "2026-12-09-13". */
function hourId(d) {
  const p = (n) => String(n).padStart(2, '0');
  return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) + '-' + p(d.getUTCHours());
}

/** UTC day bucket id, e.g. "2026-12-09". */
function dayId(d) {
  const p = (n) => String(n).padStart(2, '0');
  return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate());
}

/**
 * Core logic, kept separate from the HTTP wrapper so it can be
 * unit-tested locally without deploying. Returns
 * { httpStatus, payload }.
 */
async function handleCheck(body) {
  const { status, ms, http, key } = body || {};

  // --- 1. Authenticate the checker -----------------------------------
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

  // --- 2. Validate the payload ---------------------------------------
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

  // --- 3. Write the check doc (audit log) ----------------------------
  await db.collection('checks').add({
    ts: now,
    status: status,
    ms: msRounded,
    http: httpNum,
  });

  // --- 4. Flip meta/current + open/close incidents (transaction) -----
  let incidentId = null;
  let opened = false;
  let closed = false;
  await db.runTransaction(async (tx) => {
    const metaRef = db.doc('meta/current');
    const metaSnap = await tx.get(metaRef);
    const prev = metaSnap.exists ? metaSnap.data() : null;
    const prevStatus = prev && typeof prev.status === 'string' ? prev.status : 'unknown';
    const prevIncidentId = prev && typeof prev.incidentId === 'string' ? prev.incidentId : null;

    // Open an incident the moment a down is observed. `prevStatus`
    // 'unknown' (first check ever, or meta wiped) also opens one —
    // otherwise an outage that starts before the first check would
    // never get an incident. Its start is "first observed down".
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
      // Still down: keep pointing at the open incident. If there
      // somehow is none (e.g. meta predates incidents), open one.
      incidentId = prevIncidentId;
      if (!incidentId) {
        incidentId = openIncident();
        opened = true;
      }
    } else if (status === 'up' && prevStatus === 'down' && prevIncidentId) {
      // Site just came back: close the open incident.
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

  // --- 5. Increment the stat buckets (atomic, merge-safe) ------------
  const upInc = admin.firestore.FieldValue.increment(status === 'up' ? 1 : 0);
  const downInc = admin.firestore.FieldValue.increment(status === 'down' ? 1 : 0);
  const one = admin.firestore.FieldValue.increment(1);
  const msAdd = admin.firestore.FieldValue.increment(msRounded);
  const batch = db.batch();
  batch.set(db.doc('stats/hourly/' + hourId(nowDate)),
    { up: upInc, down: downInc, checks: one, totalMs: msAdd }, { merge: true });
  batch.set(db.doc('stats/daily/' + dayId(nowDate)),
    { up: upInc, down: downInc, checks: one, totalMs: msAdd }, { merge: true });
  await batch.commit();

  return {
    httpStatus: 200,
    payload: { ok: true, status: status, incident: incidentId, opened: opened, closed: closed },
  };
}

/** HTTP entry point (Gen 1). */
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

// Exported for local unit tests (see /tmp test harness in the report).
module.exports.handleCheck = handleCheck;
module.exports.hourId = hourId;
module.exports.dayId = dayId;
