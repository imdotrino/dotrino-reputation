'use strict';

// Verificación de sobres firmados del ecosistema Dotrino (ECDSA P-256 JWK,
// firma "raw" r||s de WebCrypto verificada con ieee-p1363). Mismo enfoque que
// geo, pero acá la clave firmante de una atestación es `data.issuer`.

const crypto = require('node:crypto');

/**
 * @param {unknown} value
 * @returns {string}  (con `undefined` suelto, `JSON.stringify` da `undefined`, como siempre)
 */
function canonicalStringify(value) {
    if (value === null || typeof value !== 'object') return /** @type {string} */ (JSON.stringify(value));
    if (Array.isArray(value)) return '[' + value.map(canonicalStringify).join(',') + ']';
    const obj = /** @type {Record<string, unknown>} */ (value);
    const keys = Object.keys(obj).sort();
    return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalStringify(obj[k])).join(',') + '}';
}

// Verifica que `signatureB64` es una firma válida de `data` hecha por `signerJwkString`.
/**
 * @param {unknown} data
 * @param {unknown} signatureB64
 * @param {unknown} signerJwkString
 * @returns {boolean}
 */
function verifySignature(data, signatureB64, signerJwkString) {
    try {
        if (!data || typeof data !== 'object') return false;
        if (typeof signerJwkString !== 'string') return false;
        if (typeof signatureB64 !== 'string' || signatureB64.length < 10) return false;
        const jwk = JSON.parse(signerJwkString);
        if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) return false;
        const keyObject = crypto.createPublicKey({
            key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk'
        });
        return crypto.verify(
            'sha256',
            Buffer.from(canonicalStringify(data), 'utf8'),
            { key: keyObject, dsaEncoding: 'ieee-p1363' },
            Buffer.from(signatureB64, 'base64')
        );
    } catch (_) { return false; }
}

/**
 * ¿ESTE SOBRE ES DE ESA IDENTIDAD? La pregunta que sustituye a «¿lo firmó `data.issuer`?».
 *
 * Antes el emisor y el firmante eran la misma llave, así que bastaba comprobar la firma
 * contra `data.issuer`. Con varios aparatos ya no: firma el APARATO, y a nombre de la
 * identidad. Verificar contra `data.issuer` obligaba a poner ahí la llave del aparato — y
 * entonces calificar desde el teléfono y desde el PC contaba como dos personas distintas.
 *
 * La cadena de selladores es lo que ata una cosa con la otra, y la comprueba el PILAR: no
 * se reimplementa aquí. Es lógica de seguridad y tenerla en dos sitios es tenerla mal en
 * uno de los dos, tarde o temprano.
 *
 * Se importa dinámicamente porque el pilar es ESM y este servidor es CommonJS.
 */
/** @type {typeof import('@dotrino/identity/assertion') | null} */
let pillarMod = null;
async function pillar() {
    if (!pillarMod) pillarMod = await import('@dotrino/identity/assertion');
    return pillarMod;
}

/**
 * `expectedProfileId` es a nombre de QUIÉN debe ir la firma. Por omisión el `issuer` del
 * sobre, que es el caso de una atestación; en un evento co-firmado son los dos jugadores
 * (`data.a` y `data.b`), y por eso se puede decir desde fuera en vez de estar clavado.
 */
/**
 * @param {Record<string, any>} data  el sobre ya parseado (`data.issuer` es a nombre de quién va por omisión)
 * @param {string | undefined} signature  la comprueba el pilar
 * @param {unknown} signer
 * @param {unknown} chain
 * @param {unknown} audience
 * @param {string} [expectedProfileId]
 * @returns {Promise<boolean>}
 */
async function verifySignedBy(data, signature, signer, chain, audience, expectedProfileId = undefined) {
    // SIN CADENA no se puede juzgar, y se dice que no en vez de caer a lo de antes: aceptar
    // «el que dice ser» sin prueba es exactamente el agujero que esto viene a cerrar.
    if (!Array.isArray(chain) || !chain.length) return false;
    if (typeof signer !== 'string' || !signer) return false;
    // Y sin saber quién SOY yo, tampoco: comparar el destinatario contra un valor que no
    // tengo es no comprobarlo.
    if (typeof audience !== 'string' || !audience) return false;
    try {
        // PARA QUIÉN ES, además de de quién. Sin destinatario, una atestación firmada para
        // este registro la aceptaba igual el índice geo, y al revés. Lo comprueba el PILAR
        // (`@dotrino/identity/assertion`), no este servidor.
        const { verifySignedFor } = await pillar();
        const r = await verifySignedFor({ data, signature, publickey: signer, chain, audience, expectedProfileId: expectedProfileId === undefined ? data.issuer : expectedProfileId });
        return !!r.ok;
    } catch (_) { return false; }
}

/**
 * @param {string} jwkString
 * @returns {string}
 */
function pubkeyId(jwkString) {
    try {
        const j = JSON.parse(jwkString);
        const canon = canonicalStringify({ crv: j.crv, kty: j.kty, x: j.x, y: j.y });
        return crypto.createHash('sha256').update(canon).digest('hex');
    } catch (_) {
        return crypto.createHash('sha256').update(String(jwkString)).digest('hex');
    }
}

/**
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function samePubkey(a, b) {
    try { const ja = JSON.parse(a), jb = JSON.parse(b); return ja.x === jb.x && ja.y === jb.y && ja.crv === jb.crv; }
    catch (_) { return a === b; }
}

// sha256 hex de una cadena (id determinista de pregunta/respuesta, etc.).
/** @param {unknown} s */
function sha256hex(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }

/**
 * Valida un recibo co-firmado de transacción: { a, b, ts, sigA, sigB }, donde
 * sigA firma {op:'receipt',a,b,ts} con la clave a, y sigB con la clave b.
 * Devuelve true sólo si AMBAS firmas son válidas y {a,b} == {issuer,subject}.
 * @param {any} receipt  lo que llegó en el sobre, sin validar: aquí se comprueba campo a campo
 * @param {string} issuer
 * @param {string} subject
 * @returns {Promise<boolean>}
 */
async function verifyReceipt(receipt, issuer, subject) {
    if (!receipt || typeof receipt !== 'object') return false;
    const { a, b, ts, sigA, sigB, signerA, chainA, signerB, chainB } = receipt;
    if (typeof a !== 'string' || typeof b !== 'string' || typeof ts !== 'number') return false;
    // El recibo debe ser entre el emisor y el sujeto (en cualquier orden).
    const pair = (samePubkey(a, issuer) && samePubkey(b, subject)) ||
                 (samePubkey(a, subject) && samePubkey(b, issuer));
    if (!pair) return false;
    // NO LLEVA DESTINATARIO, y es a propósito: el recibo no se manda solo, viaja DENTRO de
    // una atestación que ya dice para quién es. Lo que sí lleva, como todo lo demás, es la
    // cadena de cada firmante: firma el aparato y el recibo es entre dos personas, así que
    // sin ella una partida jugada desde el teléfono no podía respaldar una calificación.
    const payload = { op: 'receipt', a, b, ts };
    /**
     * @param {unknown} sig
     * @param {unknown} signer
     * @param {unknown} chain
     * @param {string} who
     */
    const half = async (sig, signer, chain, who) => {
        if (typeof sig !== 'string' || typeof signer !== 'string') return false;
        if (!Array.isArray(chain) || !chain.length) return false;
        try {
            const { verifySignedBy: verify } = await import('@dotrino/identity/acta');
            const r = await verify({ data: payload, signature: sig, publickey: signer, chain, expectedProfileId: who });
            return !!r.ok;
        } catch (_) { return false; }
    };
    return (await half(sigA, signerA, chainA, a)) && (await half(sigB, signerB, chainB, b));
}

module.exports = { verifySignature, verifySignedBy, canonicalStringify, pubkeyId, samePubkey, verifyReceipt, sha256hex };
