'use strict';

// Capa Postgres del registro de reputación. Independiente de geo: base propia.

const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');

/**
 * @typedef {import('./types').RatingRecord} RatingRecord
 * @typedef {import('./types').AttestationRecord} AttestationRecord
 * @typedef {import('./types').AttestationOut} AttestationOut
 * @typedef {import('./types').DerivedValue} DerivedValue
 * @typedef {import('./types').DerivedComputer} DerivedComputer
 * @typedef {import('./types').EventRecord} EventRecord
 * @typedef {import('./types').QuestionRecord} QuestionRecord
 * @typedef {import('./types').QuestionOut} QuestionOut
 * @typedef {import('./types').AnswerRecord} AnswerRecord
 * @typedef {import('./types').AnswerOut} AnswerOut
 */

/** @type {import('pg').Pool | null} */
let pool = null;

/**
 * La conexión. Sin `init()` antes, se para y se dice (antes salía un TypeError sobre `null`).
 * @returns {import('pg').Pool}
 */
function db() {
    if (!pool) throw new Error('db: init() was not called');
    return pool;
}

/** @param {string} [connectionString] */
async function init(connectionString) {
    pool = new Pool(connectionString ? { connectionString } : undefined);
    await pool.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
    return pool;
}

// Upsert de la atestación de un emisor sobre un sujeto (pisa la anterior).
/** @param {RatingRecord} r */
async function upsertRating(r) {
    await db().query(
        `INSERT INTO ratings
            (issuer_id, subject_id, issuer, subject, rating, indicators, notes, ts, receipt, tx_bound, signature, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9::jsonb,$10,$11,$12)
         ON CONFLICT (issuer_id, subject_id) DO UPDATE SET
            rating = EXCLUDED.rating, indicators = EXCLUDED.indicators, notes = EXCLUDED.notes, ts = EXCLUDED.ts,
            receipt = EXCLUDED.receipt, tx_bound = EXCLUDED.tx_bound,
            signature = EXCLUDED.signature, updated_at = EXCLUDED.updated_at`,
        [r.issuerId, r.subjectId, r.issuer, r.subject, r.rating ?? null, JSON.stringify(r.indicators || {}),
         r.notes ?? null, r.ts, r.receipt ? JSON.stringify(r.receipt) : null, r.txBound, r.signature, r.updatedAt]
    );
}

// Todas las atestaciones sobre un sujeto (crudas; el cliente pondera).
// Devuelve `indicators` (multiindicador) y `rating` (= confianza, compat 0.2.x).
/**
 * @param {string} subjectId
 * @param {number} limit
 * @returns {Promise<AttestationOut[]>}
 */
async function ratingsForSubject(subjectId, limit) {
    const { rows } = await db().query(
        `SELECT issuer, subject, rating, indicators, notes, ts, tx_bound
         FROM ratings WHERE subject_id = $1 ORDER BY ts DESC LIMIT $2`,
        [subjectId, limit]
    );
    return rows.map(row => {
        const indicators = (row.indicators && typeof row.indicators === 'object') ? row.indicators : {};
        if (Object.keys(indicators).length === 0 && row.rating != null) indicators.confianza = row.rating;
        const rating = row.rating != null ? row.rating
            : (typeof indicators.confianza === 'number' ? indicators.confianza : undefined);
        return {
            issuer: row.issuer, subject: row.subject,
            indicators, rating,
            notes: row.notes ?? undefined, ts: Number(row.ts), txBound: row.tx_bound
        };
    });
}

/**
 * @param {string} issuerId
 * @param {string} subjectId
 */
async function deleteRating(issuerId, subjectId) {
    await db().query('DELETE FROM ratings WHERE issuer_id = $1 AND subject_id = $2', [issuerId, subjectId]);
}

// ── Atestaciones por canal independiente (modelo primario) ──────────────────
/** @param {AttestationRecord} r */
async function upsertAttestation(r) {
    await db().query(
        `INSERT INTO attestations
            (issuer_id, subject_id, channel, issuer, subject, value, notes, ts, receipt, tx_bound, signature, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12)
         ON CONFLICT (issuer_id, subject_id, channel) DO UPDATE SET
            value = EXCLUDED.value, notes = EXCLUDED.notes, ts = EXCLUDED.ts,
            receipt = EXCLUDED.receipt, tx_bound = EXCLUDED.tx_bound,
            signature = EXCLUDED.signature, updated_at = EXCLUDED.updated_at`,
        [r.issuerId, r.subjectId, r.channel, r.issuer, r.subject, r.value,
         r.notes ?? null, r.ts, r.receipt ? JSON.stringify(r.receipt) : null, r.txBound, r.signature, r.updatedAt]
    );
}

/**
 * @param {string} issuerId
 * @param {string} subjectId
 * @param {string} channel
 */
async function deleteAttestation(issuerId, subjectId, channel) {
    await db().query('DELETE FROM attestations WHERE issuer_id=$1 AND subject_id=$2 AND channel=$3', [issuerId, subjectId, channel]);
}

// Atestaciones (por canal) sobre un sujeto. Cada fila → un indicador independiente.
/**
 * @param {string} subjectId
 * @param {number} limit
 * @returns {Promise<AttestationOut[]>}
 */
async function attestationsForSubject(subjectId, limit) {
    const { rows } = await db().query(
        `SELECT issuer, subject, channel, value, notes, ts, tx_bound
         FROM attestations WHERE subject_id = $1 ORDER BY ts DESC LIMIT $2`,
        [subjectId, limit]
    );
    return rows.map(row => ({
        issuer: row.issuer, subject: row.subject,
        indicators: { [row.channel]: row.value },
        rating: row.channel === 'confianza' ? row.value : undefined,
        notes: row.notes ?? undefined, ts: Number(row.ts), txBound: row.tx_bound
    }));
}

// ── Indicadores DERIVADOS (genérico; cada indicador tiene su computador) ─────
/**
 * @param {number} my
 * @param {number} opp
 */
function eloExpected(my, opp) { return 1 / (1 + Math.pow(10, (opp - my) / 400)); }
// Computador del ELO. outcome: 'a' | 'b' | 'draw'. K=32.
/**
 * @param {number} eloA
 * @param {number} eloB
 * @param {'a' | 'b' | 'draw'} outcome
 * @returns {{ a: number, b: number }}
 */
function nextElo(eloA, eloB, outcome) {
    const ea = eloExpected(eloA, eloB);
    const sa = outcome === 'a' ? 1 : (outcome === 'draw' ? 0.5 : 0);
    return { a: Math.round(eloA + 32 * (sa - ea)), b: Math.round(eloB + 32 * ((1 - sa) - (1 - ea))) };
}

// Registro de indicadores derivados. Cada uno: { base, step(valA,valB,outcome)→{a,b} }.
// Agregar un indicador derivado nuevo = una entrada acá (+ que el productor firme
// eventos con ese `indicator`). No requiere cambios de esquema.
/** @type {Record<string, DerivedComputer>} */
const COMPUTERS = {
    elo: { base: 1200, step: nextElo }
};
/**
 * @param {string} indicator
 * @returns {boolean}
 */
function isDerivedIndicator(indicator) { return Object.prototype.hasOwnProperty.call(COMPUTERS, indicator); }

/**
 * @param {string} playerId
 * @param {string} indicator
 * @param {string} scope
 * @returns {Promise<DerivedValue>}
 */
async function getDerived(playerId, indicator, scope) {
    const base = COMPUTERS[indicator] ? COMPUTERS[indicator].base : 0;
    const { rows } = await db().query('SELECT value, count FROM derived WHERE player_id=$1 AND indicator=$2 AND scope=$3', [playerId, indicator, scope]);
    return rows.length ? { value: rows[0].value, count: rows[0].count } : { value: base, count: 0 };
}

// Inserta un evento co-firmado (idempotente por event_id) y aplica el indicador
// derivado a ambas partes en una transacción. Si ya existía, NO re-aplica.
/**
 * @param {EventRecord} ev
 * @returns {Promise<{ a: DerivedValue, b: DerivedValue, applied: boolean }>}
 */
async function insertEventAndApply({ eventId, indicator, scope, a, b, outcome, ts, sigA, sigB, aId, bId, now }) {
    const comp = COMPUTERS[indicator];
    if (!comp) throw new Error('unknown derived indicator: ' + indicator);
    const client = await db().connect();
    try {
        await client.query('BEGIN');
        const ins = await client.query(
            `INSERT INTO events (event_id, indicator, scope, a, b, outcome, ts, sig_a, sig_b, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (event_id) DO NOTHING`,
            [eventId, indicator, scope, a, b, outcome, ts, sigA, sigB, now]
        );
        /**
         * @param {string} pid
         * @returns {Promise<DerivedValue>}
         */
        const cur = async (pid) => {
            const { rows } = await client.query('SELECT value, count FROM derived WHERE player_id=$1 AND indicator=$2 AND scope=$3 FOR UPDATE', [pid, indicator, scope]);
            return rows.length ? { value: rows[0].value, count: rows[0].count } : { value: comp.base, count: 0 };
        };
        const ca = await cur(aId), cb = await cur(bId);
        if (ins.rowCount === 0) { await client.query('COMMIT'); return { a: ca, b: cb, applied: false }; }
        const nx = comp.step(ca.value, cb.value, outcome);
        /**
         * @param {string} pid
         * @param {string} pjwk
         * @param {number} value
         * @param {number} count
         */
        const up = async (pid, pjwk, value, count) => client.query(
            `INSERT INTO derived (player_id, indicator, scope, player, value, count, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT (player_id, indicator, scope) DO UPDATE SET value=EXCLUDED.value, count=EXCLUDED.count, updated_at=EXCLUDED.updated_at`,
            [pid, indicator, scope, pjwk, value, count, now]
        );
        await up(aId, a, nx.a, ca.count + 1);
        await up(bId, b, nx.b, cb.count + 1);
        await client.query('COMMIT');
        return { a: { value: nx.a, count: ca.count + 1 }, b: { value: nx.b, count: cb.count + 1 }, applied: true };
    } catch (e) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        throw e;
    } finally {
        client.release();
    }
}

// Borra TODAS las atestaciones por canal de un par (emisor, sujeto): el
// des-calificar completo (DELETE /ratings sin `channel`).
/**
 * @param {string} issuerId
 * @param {string} subjectId
 */
async function deleteAttestationsForPair(issuerId, subjectId) {
    await db().query('DELETE FROM attestations WHERE issuer_id=$1 AND subject_id=$2', [issuerId, subjectId]);
}

// ── Preguntas y respuestas ──────────────────────────────────────────────────
/** @param {QuestionRecord} q */
async function upsertQuestion(q) {
    await db().query(
        `INSERT INTO questions (question_id, subject_id, subject, issuer_id, issuer, text, ts, signature, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (question_id) DO UPDATE SET
            text = EXCLUDED.text, ts = EXCLUDED.ts, signature = EXCLUDED.signature, updated_at = EXCLUDED.updated_at`,
        [q.questionId, q.subjectId, q.subject, q.issuerId, q.issuer, q.text, q.ts, q.signature, q.updatedAt]
    );
}

// Preguntas de un sujeto, cada una con su conteo CRUDO de respuestas (señal
// débil; el orden real lo pondera el cliente por credibilidad de respondedores).
/**
 * @param {string} subjectId
 * @param {number} limit
 * @returns {Promise<QuestionOut[]>}
 */
async function questionsForSubject(subjectId, limit) {
    const { rows } = await db().query(
        `SELECT q.question_id, q.subject, q.issuer, q.text, q.ts,
                (SELECT COUNT(*) FROM answers a WHERE a.question_id = q.question_id) AS answer_count
         FROM questions q WHERE q.subject_id = $1 ORDER BY q.ts DESC LIMIT $2`,
        [subjectId, limit]
    );
    return rows.map(r => ({
        questionId: r.question_id, subject: r.subject, issuer: r.issuer,
        text: r.text, ts: Number(r.ts), answerCount: Number(r.answer_count)
    }));
}

/** @param {string} questionId */
async function questionExists(questionId) {
    const { rowCount } = await db().query('SELECT 1 FROM questions WHERE question_id=$1', [questionId]);
    return (rowCount ?? 0) > 0;
}

// Sólo el AUTOR borra su pregunta; sus respuestas caen con ella.
/**
 * @param {string} questionId
 * @param {string} issuerId
 * @returns {Promise<number>}  cuántas se borraron
 */
async function deleteQuestion(questionId, issuerId) {
    const { rowCount } = await db().query('DELETE FROM questions WHERE question_id=$1 AND issuer_id=$2', [questionId, issuerId]);
    if (rowCount) await db().query('DELETE FROM answers WHERE question_id=$1', [questionId]);
    return rowCount ?? 0;
}

// Una respuesta vigente por (pregunta, emisor). Guarda anti-rollback: sólo pisa
// si el `ts` nuevo es mayor (un sobre viejo no puede revertir una edición).
/** @param {AnswerRecord} a */
async function upsertAnswer(a) {
    await db().query(
        `INSERT INTO answers (question_id, issuer_id, issuer, text, ts, signature, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (question_id, issuer_id) DO UPDATE SET
            text = EXCLUDED.text, ts = EXCLUDED.ts, signature = EXCLUDED.signature, updated_at = EXCLUDED.updated_at
         WHERE answers.ts < EXCLUDED.ts`,
        [a.questionId, a.issuerId, a.issuer, a.text, a.ts, a.signature, a.updatedAt]
    );
}

/**
 * @param {string} questionId
 * @param {number} limit
 * @returns {Promise<AnswerOut[]>}
 */
async function answersForQuestion(questionId, limit) {
    const { rows } = await db().query(
        `SELECT issuer, text, ts FROM answers WHERE question_id=$1 ORDER BY ts DESC LIMIT $2`,
        [questionId, limit]
    );
    return rows.map(r => ({ issuer: r.issuer, text: r.text, ts: Number(r.ts) }));
}

/**
 * @param {string} questionId
 * @param {string} issuerId
 * @returns {Promise<number>}  cuántas se borraron
 */
async function deleteAnswer(questionId, issuerId) {
    const { rowCount } = await db().query('DELETE FROM answers WHERE question_id=$1 AND issuer_id=$2', [questionId, issuerId]);
    return rowCount ?? 0;
}

// ── Verificaciones (op:'verify') ────────────────────────────────────────────
/**
 * @param {{ issuerId: string, subjectId: string, channel: string, issuer: string, subject: string, claim: string, data: object, signature: string, signer: string | null, chain: unknown[] | null, ts: number, updatedAt: number }} v
 */
async function upsertVerification(v) {
    await db().query(
        `INSERT INTO verifications
            (issuer_id, subject_id, channel, issuer, subject, claim, data, signature, signer, chain, ts, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10::jsonb,$11,$12)
         ON CONFLICT (issuer_id, subject_id, channel) DO UPDATE SET
            claim = EXCLUDED.claim, data = EXCLUDED.data, signature = EXCLUDED.signature,
            signer = EXCLUDED.signer, chain = EXCLUDED.chain, ts = EXCLUDED.ts, updated_at = EXCLUDED.updated_at
         WHERE verifications.ts <= EXCLUDED.ts`,
        [v.issuerId, v.subjectId, v.channel, v.issuer, v.subject, v.claim, JSON.stringify(v.data),
         v.signature, v.signer, v.chain ? JSON.stringify(v.chain) : null, v.ts, v.updatedAt]
    );
}

/**
 * Deshace las verificaciones de (verificador, sujeto, servicio) firmadas hasta `ts`.
 * @param {string} issuerId
 * @param {string} subjectId
 * @param {string} channel
 * @param {number} ts
 * @returns {Promise<number>}  cuántas borró
 */
async function deleteVerification(issuerId, subjectId, channel, ts) {
    const { rowCount } = await db().query(
        'DELETE FROM verifications WHERE issuer_id=$1 AND subject_id=$2 AND channel=$3 AND ts <= $4',
        [issuerId, subjectId, channel, ts]);
    return rowCount ?? 0;
}

/**
 * @param {string} subjectId
 * @param {number} limit
 */
async function verificationsForSubject(subjectId, limit) {
    const { rows } = await db().query(
        `SELECT data, signature, signer, chain FROM verifications
         WHERE subject_id = $1 ORDER BY ts DESC LIMIT $2`, [subjectId, limit]);
    return rows.map(row => ({ data: row.data, signature: row.signature, signer: row.signer ?? undefined, chain: row.chain ?? undefined }));
}

async function close() { if (pool) await pool.end(); pool = null; }

module.exports = {
    init, upsertRating, ratingsForSubject, deleteRating,
    upsertAttestation, deleteAttestation, deleteAttestationsForPair, attestationsForSubject,
    getDerived, insertEventAndApply, isDerivedIndicator, nextElo,
    upsertQuestion, questionsForSubject, questionExists, deleteQuestion,
    upsertAnswer, answersForQuestion, deleteAnswer,
    upsertVerification, deleteVerification, verificationsForSubject, close
};
