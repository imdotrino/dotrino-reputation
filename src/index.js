/**
 * @dotrino/reputation — cliente del registro de reputación del ecosistema
 * (backend `rep.dotrino.com`). Quinto pilar del ecosistema.
 *
 * MODELO (ver discusión de diseño):
 *  - El registro es un **tablón público de atestaciones FIRMADAS**, no un juez.
 *    Guarda filas { subject, issuer, rating, notes?, ts, receipt? } cada una
 *    firmada por el emisor. NO calcula un score global (eso sería trivial de
 *    atacar con sybils).
 *  - El **significado se computa en el cliente**: `aggregateTrust` pondera cada
 *    atestación por cuánto confía EL OBSERVADOR en quien la emite (web-of-trust
 *    transitivo, anclado en vos, con decaimiento por distancia). Los emisores
 *    que no rastreás a alguien en quien confiás pesan ~0 → un flood de bots vale
 *    0. No hay número global que mover.
 *  - Identidad/firma desde el vault (`id.dotrino.com`), igual patrón que geo.
 *
 * Es complementario al web-of-trust LOCAL del vault: local = mi opinión;
 * registro = atestaciones firmadas compartidas y consultables (disponibilidad).
 */

import { canonicalStringify } from './canonical.js'
import { isJwk } from './subject.js'
import { isSlug } from './slug.js'

/**
 * @typedef {import('./types.js').Attestation} Attestation
 * @typedef {import('./types.js').Indicators} Indicators
 * @typedef {import('./types.js').AggregateConfig} AggregateConfig
 * @typedef {import('./types.js').AggregateResult} AggregateResult
 * @typedef {import('./types.js').IndicatorScore} IndicatorScore
 * @typedef {import('./types.js').Receipt} Receipt
 * @typedef {import('./types.js').ReputationClient} ReputationClient
 * @typedef {import('./types.js').ReputationClientOptions} ReputationClientOptions
 * @typedef {import('./types.js').CoSignedEvent} CoSignedEvent
 * @typedef {import('./types.js').Answer} Answer
 * @typedef {import('./types.js').RankedQuestion} RankedQuestion
 * @typedef {import('./types.js').DerivedEntry} DerivedEntry
 * @typedef {(pk: string) => Promise<Attestation[]>} FetchRatings
 * @typedef {(pk: string, depth?: number, visited?: Set<string>) => Promise<number>} Credibility
 * @typedef {{ ts: number, value?: unknown, error?: unknown }} CacheEntry
 */

export { canonicalStringify } from './canonical.js'
export { isSlug } from './slug.js'
export {
  subjectRef, parseSubjectRef, detectSubjectType, sha256hex, isJwk, SUBJECT_TYPES
} from './subject.js'

// El backend del pilar vive en `rep.dotrino.com` (la web pública del pilar es
// `reputation.dotrino.com`). Un nodo autohospedado pasa su propio `baseUrl`.
const DEFAULT_BASE = 'https://rep.dotrino.com'

/**
 * @param {object} [opts]  `signData` y `getPublicKeyJwk` hacen falta (si no, lanza)
 * @param {(data:object)=>Promise<import('./types.js').SignDataResult>} [opts.signData]
 *   Firma del vault. Devuelve el PAQUETE, no solo la firma: quién firmó (`publickey`) y la
 *   cadena que lo prueba (`chain`).
 * @param {()=>Promise<string>} [opts.getPublicKeyJwk]
 *   MI IDENTIDAD, que es el `profileId` — no la llave de este aparato.
 *
 *   La diferencia no es cosmética: si pasas la del aparato, calificar desde el teléfono y
 *   desde el PC cuenta como DOS personas distintas y tu reputación se reparte entre ellas
 *   en vez de acumularse. La app lo saca de `identity.profileActa()`, no de `me.publickey`.
 * @param {string} [opts.baseUrl]                           default https://rep.dotrino.com
 * @param {typeof fetch} [opts.fetch]
 * @returns {ReputationClient}
 */
export function createReputationClient ({ signData, getPublicKeyJwk, baseUrl = DEFAULT_BASE, fetch: f } = {}) {
  if (typeof signData !== 'function' || typeof getPublicKeyJwk !== 'function') {
    throw new Error('dotrino-reputation: signData and getPublicKeyJwk are required (from the vault)')
  }
  // Si queda en null, la línea siguiente lanza: de ahí en adelante siempre es un fetch.
  const doFetch = /** @type {typeof fetch} */ (f || (typeof fetch !== 'undefined' ? fetch.bind(globalThis) : null))
  if (!doFetch) throw new Error('dotrino-reputation: no fetch available; inject it in opts.fetch')
  // Comprobadas arriba (si falta alguna, lanza).
  const sign = signData
  const issuerKey = getPublicKeyJwk
  const base = baseUrl.replace(/\/+$/, '')
  // PARA QUIÉN va lo que firmamos. Sale del `baseUrl`, no de una constante: quien
  // autohospeda su registro tiene otro destinatario, y con un valor fijo una atestación
  // firmada para el nuestro valdría ante el suyo. Si el `baseUrl` no es una URL, revienta
  // AQUÍ, al crear el cliente, y no al calificar.
  const aud = new URL(base).origin

  /**
   * Publica (o reemplaza) MI atestación sobre `subject`. Firmada por el vault.
   * MULTIINDICADOR: pasás un mapa `indicators` (p.ej. { confianza: 5, afinidad: 3 }).
   * Cada indicador es un eje independiente, entero 0..5. `confianza` es el eje
   * especial: es el ancla de credibilidad anti-sybil con la que se ponderan TODOS
   * los indicadores. Compat: `rating` (número) = atajo de `{ confianza: rating }`.
   * @param {object} p
   * @param {string} p.subject
   * @param {Object<string,number>} [p.indicators]  mapa indicador→0..5
   * @param {number} [p.rating]   atajo: equivale a indicators.confianza
   * @param {string} [p.notes]
   * @param {object} [p.receipt]
   * @returns {Promise<{ok:true, txBound:boolean}>}
   */
  /**
   * Firma y arma el paquete que viaja: `{ data, signature, chain }`.
   *
   * `data.issuer` sale del propio paquete de la firma (el `profileId`), no de preguntar
   * aparte: si el que firma y el que dice ser no salieran del mismo sitio, se podrían
   * separar — y eso es exactamente lo que hay que impedir. La cadena va al lado para que
   * quien recibe pueda comprobar que ese firmante habla por esa identidad, sin preguntarle
   * a nadie.
   */
  /**
   * @param {Record<string, unknown>} base_
   * @param {(data: Record<string, unknown>) => void} [extra]
   */
  async function signRequest (base_, extra) {
    /** @type {Record<string, unknown>} */
    const data = { ...base_, aud, issuer: await issuerKey() }
    if (extra) extra(data)
    const res = await sign(data)
    // AQUÍ HABÍA UN REPLIEGUE: si la firma venía como texto suelto (un vault viejo) se
    // mandaba sin cadena. Eso ya no vale nada —el registro rechaza lo que no puede
    // comprobar— y encima escondía el fallo real: se veía un 401 en vez de «tu vault no
    // devuelve la cadena». Se para y se dice.
    if (typeof res === 'string') {
      throw new Error('dotrino-reputation: signData must return { signature, publickey, chain } (vault >= 0.84); without the chain the registry cannot check who signs for you')
    }
    // `signer` es la llave que FIRMÓ (el aparato); `data.issuer` es a nombre de quién va
    // (la identidad). Antes eran lo mismo y por eso no hacía falta mandarlo; ahora quien
    // recibe necesita los dos para poder comprobar que el primero habla por el segundo.
    return {
      data,
      signature: res.signature,
      ...(res.publickey ? { signer: res.publickey } : {}),
      ...(res.chain?.length ? { chain: res.chain } : {})
    }
  }

  /** @param {Partial<import('./types.js').PublishRatingInput>} [input] */
  async function publishRating ({ subject, indicators, rating, notes, receipt, now } = {}) {
    if (typeof subject !== 'string' || !subject) throw new Error('subject required')
    const map = normalizeIndicators(indicators, rating)
    if (!Object.keys(map).length) throw new Error('indicators required (map indicator→0..5)')
    // EL `issuer` ES LA IDENTIDAD, NO EL APARATO. Antes se ponía la llave del aparato que
    // firmaba, así que calificar desde el teléfono y desde el PC contaba como DOS personas
    // distintas — y la reputación se repartía entre ellas en vez de acumularse en ti.
    // Ahora sale del paquete de la firma, que dice a nombre de quién va.
    const signed = await signRequest({ op: 'rating', subject, indicators: map, ts: now ?? Date.now() }, (d) => {
      // `rating` (= confianza) además de `indicators`, por compat con 0.2.x.
      if (typeof map.confianza === 'number') d.rating = map.confianza
      if (notes != null) d.notes = String(notes).slice(0, 280)
      if (receipt) d.receipt = receipt
    })
    ratingsCache.delete(subject) // mi atestación cambió → invalidá la lectura cacheada
    return handle(await doFetch(`${base}/ratings`, {
      method: 'PUT', headers: { 'content-type': 'application/json' },
      body: JSON.stringify(signed)
    }))
  }

  /**
   * Retira MI atestación sobre `subject` (tombstone firmado).
   * @param {{ subject?: string, now?: number }} [input]
   */
  async function removeRating ({ subject, now } = {}) {
    const signed = await signRequest({ op: 'unrate', subject, ts: now ?? Date.now() })
    // Sin `subject` el registro lo rechaza; borrar la clave `undefined` no hace nada.
    ratingsCache.delete(/** @type {string} */ (subject)) // mi atestación cambió → invalidá la lectura cacheada
    return handle(await doFetch(`${base}/ratings`, {
      method: 'DELETE', headers: { 'content-type': 'application/json' },
      body: JSON.stringify(signed)
    }))
  }

  // Cache + dedup de lecturas. `aggregateTrust` se llama por peer en caminos
  // calientes (p.ej. el messenger valida "avalado por tu red" en CADA mensaje
  // entrante) y se abre en abanico recursivo (subject + cada issuer). Sin esto,
  // una ráfaga de mensajes dispara miles de `GET /ratings?subject=...` idénticos
  // a la vez y agota el pool de conexiones del navegador
  // (ERR_INSUFFICIENT_RESOURCES). Cache positivo corto + cache negativo (para no
  // martillar un registro caído) + dedup de peticiones en vuelo: la ráfaga
  // colapsa a UNA sola petición por sujeto.
  const RATINGS_TTL = 30_000      // ms — frescura de un resultado OK
  const RATINGS_NEG_TTL = 5_000   // ms — backoff tras un error
  /** @type {Map<string, CacheEntry>} */
  const ratingsCache = new Map()    // subject -> { ts, value?|error? }
  /** @type {Map<string, Promise<any>>} */
  const ratingsInflight = new Map() // subject -> Promise

  /**
   * Trae TODAS las atestaciones sobre un sujeto (crudas, sin ponderar).
   * Cada una incluye el `issuer` (JWK) para que el cliente pueda re-verificar y
   * ponderar. Lectura pública. Memoizada (TTL corto) y deduplicada en vuelo.
   * @param {string} subject  pubkey JWK string
   * @returns {Promise<{attestations: Attestation[]}>}
   */
  function getRatings (subject) {
    if (typeof subject !== 'string' || !subject) {
      return Promise.reject(new Error('subject required'))
    }
    const params = new URLSearchParams({ subject })
    return memoGet(ratingsCache, ratingsInflight, subject, () => `${base}/ratings?${params.toString()}`)
  }

  /**
   * AGREGACIÓN ANTI-SYBIL, anclada en el observador. Pondera cada atestación por
   * la credibilidad que VOS le dais a su emisor (confianza transitiva con
   * decaimiento). Devuelve un score sólo de fuentes que rastreás a tu confianza;
   * el flood de bots desconocidos no mueve la aguja.
   *
   * @param {string} subject
   * @param {object} [cfg]  `trustOf` hace falta (si no, lanza)
   * @param {(pk:string)=>Promise<number|null>} [cfg.trustOf]  mi confianza en pk: 0..1, o null si no tengo opinión. (1 para mí.)
   * @param {FetchRatings} [cfg.fetchRatings]  default = getRatings desempaquetado
   * @param {string | null} [cfg.myPubkey]   mi JWK (credibilidad 1)
   * @param {number} [cfg.maxDepth=2] saltos de confianza transitiva
   * @param {number} [cfg.decay=0.5]  factor por salto
   * @param {number} [cfg.minCredibility=0.05] umbral para contar una fuente como "de tu red"
   * @returns {Promise<AggregateResult>}
   */
  async function aggregateTrust (subject, cfg = {}) {
    const {
      trustOf,
      fetchRatings = async pk => (await getRatings(pk)).attestations,
      myPubkey = null,
      maxDepth = 2,
      decay = 0.5,
      minCredibility = 0.05
    } = cfg
    if (typeof trustOf !== 'function') throw new Error('aggregateTrust: trustOf is required')

    // Credibilidad transitiva de la OPINIÓN de `pk` para mí, anclada en el
    // observador (fábrica compartida con credibilityOf/rankQuestions).
    const credibility = makeCredibility({ trustOf, fetchRatings, myPubkey, maxDepth, decay })

    /** @type {Attestation[]} */
    let atts = []
    try { atts = await fetchRatings(subject) } catch (_) { atts = [] }

    // Acumuladores POR INDICADOR (la unión de los que aparezcan). Cada eje se
    // agrega igual: media ponderada por la credibilidad (anclada en confianza).
    /** @type {Record<string, { weightedSum: number, totalW: number, trustedCount: number }>} */
    const acc = {} // indicador -> { weightedSum, totalW, trustedCount }
    /**
     * @param {string} k
     * @param {number} cred
     * @param {number} val
     */
    const bump = (k, cred, val) => {
      const a = acc[k] || (acc[k] = { weightedSum: 0, totalW: 0, trustedCount: 0 })
      a.weightedSum += cred * val; a.totalW += cred; a.trustedCount++
    }
    let txBoundCount = 0
    /** @type {AggregateResult['samples']} */
    const samples = []
    for (const a of atts) {
      if (!a || typeof a.issuer !== 'string') continue
      if (samePubkey(a.issuer, subject)) continue // nadie se auto-califica con peso
      const ind = attIndicators(a)
      if (!Object.keys(ind).length) continue
      const cred = await credibility(a.issuer, 1, new Set([pubkeyId(subject)]))
      if (a.txBound) txBoundCount++
      if (cred >= minCredibility) {
        for (const [k, v] of Object.entries(ind)) if (typeof v === 'number') bump(k, cred, v)
      }
      samples.push({ issuer: a.issuer, indicators: ind, credibility: round3(cred), txBound: !!a.txBound, notes: a.notes })
    }
    samples.sort((x, y) => y.credibility - x.credibility)

    // Resultado por indicador.
    /** @type {Record<string, IndicatorScore>} */
    const indicators = {}
    for (const [k, a] of Object.entries(acc)) {
      indicators[k] = {
        score: a.totalW > 0 ? clamp01((a.weightedSum / a.totalW) / 5) : null,
        confidence: round3(1 - Math.exp(-a.totalW)),
        trustedCount: a.trustedCount
      }
    }
    // Top-level = confianza, por compat con código que lee `.score`/`.trustedCount`.
    const c = indicators.confianza || { score: null, confidence: 0, trustedCount: 0 }
    return {
      score: c.score, confidence: c.confidence, trustedCount: c.trustedCount,
      rawCount: atts.length, txBoundCount, samples, indicators
    }
  }

  // ── Atestación por CANAL independiente (tipo "atestación") ─────────
  /** Publica MI atestación de UN indicador (canal) sobre `subject`: un registro
   *  independiente firmado {op:'rate', subject, issuer, channel, value, ts}.
   * @param {{ subject?: string, channel?: string, value?: number, notes?: string, receipt?: Receipt, now?: number }} [input]
   */
  async function rate ({ subject, channel, value, notes, receipt, now } = {}) {
    if (typeof subject !== 'string' || !subject) throw new Error('subject required')
    if (!isSlug(channel)) throw new Error('invalid channel (slug)')
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 5) throw new Error('value must be an integer 0..5')
    const signed = await signRequest({ op: 'rate', subject, channel, value, ts: now ?? Date.now() }, (d) => {
      if (notes != null) d.notes = String(notes).slice(0, 280)
      if (receipt) d.receipt = receipt
    })
    ratingsCache.delete(subject)
    return handle(await doFetch(`${base}/ratings`, {
      method: 'PUT', headers: { 'content-type': 'application/json' },
      body: JSON.stringify(signed)
    }))
  }

  // ── Indicadores DERIVADOS (tipo "derivado": elo, …) ────────────────
  /** Publica un evento CO-FIRMADO de un indicador derivado ({data,sigA,sigB}).
   *  La co-firma se arma fuera (p.ej. el lobby). Idempotente por (indicator,scope,a,b,ts).
   * @param {Partial<CoSignedEvent>} [input]  todo hace falta: lo que falte, lanza
   */
  async function reportEvent ({ data, sigA, sigB, signerA, chainA, signerB, chainB } = {}) {
    if (!data || typeof data !== 'object') throw new Error('data required')
    if (data.aud !== aud) throw new Error('dotrino-reputation: the event was signed for another registry (aud)')
    if (typeof sigA !== 'string' || typeof sigB !== 'string') throw new Error('sigA and sigB required')
    // Cada mitad va con QUIÉN la firmó y su cadena: firma el aparato, y el evento es de la
    // identidad. Sin eso el registro no puede comprobar que ese aparato habla por ese
    // jugador, y una partida jugada desde el teléfono no contaría.
    if (typeof signerA !== 'string' || typeof signerB !== 'string') throw new Error('signerA and signerB required')
    if (!Array.isArray(chainA) || !chainA.length || !Array.isArray(chainB) || !chainB.length) {
      throw new Error('chainA and chainB required')
    }
    return handle(await doFetch(`${base}/events`, {
      method: 'PUT', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ data, sigA, signerA, chainA, sigB, signerB, chainB })
    }))
  }

  /**
   * Valor derivado actual de un jugador → { value, count }.
   * @param {string} player
   * @param {string} indicator
   * @param {string} [scope]
   * @returns {Promise<DerivedEntry | null>}
   */
  async function getDerived (player, indicator, scope = '') {
    if (!player || !indicator) return null
    try {
      const res = await handle(await doFetch(`${base}/derived?player=${encodeURIComponent(player)}&indicator=${encodeURIComponent(indicator)}&scope=${encodeURIComponent(scope)}`))
      return { value: res.value, count: res.count }
    } catch (_) { return null }
  }

  // ── Credibilidad standalone (para ordenar listas por reputación) ───
  /**
   * Credibilidad de la opinión de `pk` para MÍ, en [0,1] — el mismo peso
   * anti-sybil que usa aggregateTrust, pero expuesto para ordenar listas
   * (respuestas, aportes) por reputación anclada en tu red.
   * @param {string} pk
   * @param {Partial<AggregateConfig>} [cfg]  `trustOf` hace falta (si no, lanza)
   */
  async function credibilityOf (pk, cfg = {}) {
    const {
      trustOf,
      fetchRatings = async p => (await getRatings(p)).attestations,
      myPubkey = null, maxDepth = 2, decay = 0.5
    } = cfg
    const credibility = makeCredibility({ trustOf, fetchRatings, myPubkey, maxDepth, decay })
    return credibility(pk, 1, new Set())
  }

  // ── Preguntas y respuestas sobre un sujeto ─────────────────────────
  /** @type {Map<string, CacheEntry>} */
  const questionsCache = new Map()   // subject -> { ts, value?|error? }
  /** @type {Map<string, Promise<any>>} */
  const questionsInflight = new Map()
  /** @type {Map<string, CacheEntry>} */
  const answersCache = new Map()     // questionId -> { ts, value?|error? }
  /** @type {Map<string, Promise<any>>} */
  const answersInflight = new Map()

  // Caché con TTL + caché negativa + dedup en vuelo, parametrizado por store (lo usan
  // getRatings, las preguntas y las respuestas).
  /**
   * @param {Map<string, CacheEntry>} cache
   * @param {Map<string, Promise<any>>} inflight
   * @param {string} key
   * @param {() => string} urlBuilder
   * @returns {Promise<any>}  el JSON de esa ruta del registro (la forma la da cada ruta)
   */
  function memoGet (cache, inflight, key, urlBuilder) {
    const cached = cache.get(key)
    if (cached) {
      const ttl = cached.error ? RATINGS_NEG_TTL : RATINGS_TTL
      if (Date.now() - cached.ts < ttl) return cached.error ? Promise.reject(cached.error) : Promise.resolve(cached.value)
    }
    const pending = inflight.get(key)
    if (pending) return pending
    const p = Promise.resolve()
      .then(() => doFetch(urlBuilder()))
      .then(r => handle(r))
      .then(
        value => { cache.set(key, { ts: Date.now(), value }); return value },
        error => { cache.set(key, { ts: Date.now(), error }); throw error }
      )
      .finally(() => { inflight.delete(key) })
    inflight.set(key, p)
    return p
  }

  /**
   * Publica MI pregunta sobre `subject` (firmada). → { ok, questionId }.
   * @param {{ subject?: string, text?: string, now?: number }} [input]
   */
  async function postQuestion ({ subject, text, now } = {}) {
    if (typeof subject !== 'string' || !subject) throw new Error('subject required')
    const t = String(text ?? '').trim()
    if (!t) throw new Error('text required')
    if (t.length > 280) throw new Error('text max 280')
    const signed = await signRequest({ op: 'question', subject, text: t, ts: now ?? Date.now() })
    questionsCache.delete(subject)
    return handle(await doFetch(`${base}/questions`, {
      method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed)
    }))
  }

  /**
   * Publica/reemplaza MI respuesta a una pregunta (una por perfil). → { ok }.
   * @param {{ questionId?: string, text?: string, now?: number }} [input]
   */
  async function postAnswer ({ questionId, text, now } = {}) {
    if (typeof questionId !== 'string' || !questionId) throw new Error('questionId required')
    const t = String(text ?? '').trim()
    if (!t) throw new Error('text required')
    if (t.length > 280) throw new Error('text max 280')
    const signed = await signRequest({ op: 'answer', questionId, text: t, ts: now ?? Date.now() })
    answersCache.delete(questionId)
    return handle(await doFetch(`${base}/answers`, {
      method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed)
    }))
  }

  /**
   * Preguntas crudas sobre un sujeto (memoizada). → { questions: [...] }.
   * @param {string} subject
   * @returns {Promise<{ questions: import('./types.js').Question[] }>}
   */
  function getQuestions (subject) {
    if (typeof subject !== 'string' || !subject) return Promise.reject(new Error('subject required'))
    return memoGet(questionsCache, questionsInflight, subject,
      () => `${base}/questions?${new URLSearchParams({ subject }).toString()}`)
  }

  /**
   * Respuestas crudas a una pregunta (memoizada). → { answers: [...] }.
   * @param {string} questionId
   * @returns {Promise<{ answers: Answer[] }>}
   */
  function getAnswers (questionId) {
    if (typeof questionId !== 'string' || !questionId) return Promise.reject(new Error('questionId required'))
    return memoGet(answersCache, answersInflight, questionId,
      () => `${base}/answers?${new URLSearchParams({ question: questionId }).toString()}`)
  }

  /**
   * Retira MI pregunta (tombstone firmado; sólo el autor).
   * @param {{ questionId?: string, subject?: string, now?: number }} [input]
   */
  async function removeQuestion ({ questionId, subject, now } = {}) {
    if (typeof questionId !== 'string' || !questionId) throw new Error('questionId required')
    const signed = await signRequest({ op: 'delquestion', questionId, ts: now ?? Date.now() })
    if (subject) questionsCache.delete(subject)
    answersCache.delete(questionId)
    return handle(await doFetch(`${base}/questions`, {
      method: 'DELETE', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed)
    }))
  }

  /**
   * Retira MI respuesta a una pregunta (tombstone firmado).
   * @param {{ questionId?: string, now?: number }} [input]
   */
  async function removeAnswer ({ questionId, now } = {}) {
    if (typeof questionId !== 'string' || !questionId) throw new Error('questionId required')
    const signed = await signRequest({ op: 'delanswer', questionId, ts: now ?? Date.now() })
    answersCache.delete(questionId)
    return handle(await doFetch(`${base}/answers`, {
      method: 'DELETE', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed)
    }))
  }

  /**
   * Ordena las preguntas de un sujeto por la CREDIBILIDAD SUMADA de quienes las
   * responden (anti-sybil, anclado en tu red): una respuesta de reputación real
   * en tu web-of-trust pesa más que millones de desconocidos. Reusa un solo
   * motor de credibilidad (cache compartido) para todas las preguntas.
   *
   * @param {string} subject
   * @param {Partial<AggregateConfig>} [cfg]  `trustOf` hace falta (si no, lanza)
   * @returns {Promise<RankedQuestion[]>}
   */
  async function rankQuestions (subject, cfg = {}) {
    const {
      trustOf,
      fetchRatings = async p => (await getRatings(p)).attestations,
      myPubkey = null, maxDepth = 2, decay = 0.5, minCredibility = 0.05
    } = cfg
    const credibility = makeCredibility({ trustOf, fetchRatings, myPubkey, maxDepth, decay })
    const { questions } = await getQuestions(subject)
    /** @type {RankedQuestion[]} */
    const out = []
    for (const q of (questions || [])) {
      /** @type {Answer[]} */
      let answers = []
      try { answers = (await getAnswers(q.questionId)).answers || [] } catch (_) { answers = [] }
      // Una respuesta por emisor (dedup); quedarse con la más reciente.
      /** @type {Map<string, Answer>} */
      const byAnswerer = new Map()
      for (const a of answers) {
        if (!a || typeof a.issuer !== 'string') continue
        const id = pubkeyId(a.issuer)
        const prev = byAnswerer.get(id)
        if (!prev || (a.ts || 0) > (prev.ts || 0)) byAnswerer.set(id, a)
      }
      let weight = 0
      let weightedAnswerers = 0
      /** @type {RankedQuestion['answers']} */
      const scored = []
      for (const a of byAnswerer.values()) {
        const cred = await credibility(a.issuer, 1, new Set())
        weight += cred
        if (cred >= minCredibility) weightedAnswerers++
        scored.push({ ...a, credibility: round3(cred) })
      }
      scored.sort((x, y) => y.credibility - x.credibility)
      out.push({
        question: q,
        weight: round3(weight),
        weightedAnswerers,
        rawAnswerCount: byAnswerer.size,
        answers: scored
      })
    }
    out.sort((x, y) =>
      (y.weight - x.weight) ||
      (y.rawAnswerCount - x.rawAnswerCount) ||
      ((y.question.ts || 0) - (x.question.ts || 0)))
    return out
  }

  /**
   * Retira MI atestación de UN canal (des-calificar un eje).
   * @param {{ subject?: string, channel?: string, now?: number }} [input]
   */
  async function removeChannel ({ subject, channel, now } = {}) {
    if (typeof subject !== 'string' || !subject) throw new Error('subject required')
    if (!isSlug(channel)) throw new Error('invalid channel (slug)')
    const signed = await signRequest({ op: 'unrate', subject, channel, ts: now ?? Date.now() })
    ratingsCache.delete(subject)
    return handle(await doFetch(`${base}/ratings`, {
      method: 'DELETE', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed)
    }))
  }

  /**
   * Doy fe, como VERIFICADOR, de que `subject` controla una cuenta en `channel`. El handle
   * no viaja: verificado ≠ revelar (el vínculo lo guarda quien verifica).
   * @param {{ subject?: string, channel?: string, claim?: 'controls' | 'member', now?: number }} [input]
   * @returns {Promise<{ ok: true }>}
   */
  async function verify ({ subject, channel, claim = 'controls', now } = {}) {
    if (typeof subject !== 'string' || !subject) throw new Error('subject required')
    if (!isSlug(channel)) throw new Error('invalid channel (slug)')
    const signed = await signRequest({ op: 'verify', subject, channel, claim, ts: now ?? Date.now() })
    return handle(await doFetch(`${base}/verifications`, {
      method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed)
    }))
  }

  /**
   * Deshace una verificación. La firma el verificado (quita su enlace) o el verificador
   * (lo retira). Borra las de (verifier, subject, channel) firmadas hasta ahora.
   * @param {{ subject?: string, verifier?: string, channel?: string, now?: number }} [input]
   * @returns {Promise<{ ok: true, removed: number }>}
   */
  async function unverify ({ subject, verifier, channel, now } = {}) {
    if (typeof subject !== 'string' || !subject) throw new Error('subject required')
    if (typeof verifier !== 'string' || !verifier) throw new Error('verifier required')
    if (!isSlug(channel)) throw new Error('invalid channel (slug)')
    const signed = await signRequest({ op: 'unverify', subject, verifier, channel, ts: now ?? Date.now() })
    return handle(await doFetch(`${base}/verifications`, {
      method: 'DELETE', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed)
    }))
  }

  /**
   * Verificaciones vigentes de un sujeto, como paquetes firmados (`{ data, signature, signer, chain }`).
   * Quien las pinta comprueba cada firma y pondera por la confianza en el verificador.
   * @param {string} subject
   * @returns {Promise<{ verifications: import('./types.js').SignedVerification[] }>}
   */
  async function getVerifications (subject) {
    if (typeof subject !== 'string' || !subject) throw new Error('subject required')
    return handle(await doFetch(`${base}/verifications?${new URLSearchParams({ subject }).toString()}`))
  }

  return {
    // PARA QUIÉN firma este cliente. Se expone porque el evento co-firmado del lobby lo
    // necesita ANTES de firmar: el destinatario va dentro de lo que firman las dos partes,
    // así que ponerlo al publicar no valdría de nada — la firma no lo cubriría.
    audience: aud,
    publishRating, rate, removeRating, removeChannel, getRatings, aggregateTrust,
    credibilityOf, reportEvent, getDerived,
    postQuestion, postAnswer, getQuestions, getAnswers, removeQuestion, removeAnswer, rankQuestions,
    verify, unverify, getVerifications
  }
}

// Normaliza la entrada de indicadores: mapa {nombre:0..5} y/o `rating` (=confianza).
// Valida nombres (slug corto) y valores (entero 0..5). Máx 12 indicadores.
/**
 * @param {unknown} indicators
 * @param {unknown} rating
 * @returns {Indicators}
 */
function normalizeIndicators (indicators, rating) {
  /** @type {Record<string, unknown>} */
  const out = {}
  if (typeof rating === 'number') out.confianza = rating
  if (indicators && typeof indicators === 'object') {
    for (const [k, v] of Object.entries(indicators)) {
      if (!isSlug(k)) continue
      if (Number.isInteger(v) && v >= 0 && v <= 5) out[k] = v
    }
  }
  for (const k of Object.keys(out)) {
    const v = /** @type {number} */ (out[k])
    if (!Number.isInteger(v) || v < 0 || v > 5) throw new Error(`indicator ${k}: integer 0..5 required`)
  }
  // Aquí ya son todos enteros 0..5 (lo de arriba lanza si no).
  return /** @type {Indicators} */ (Object.fromEntries(Object.entries(out).slice(0, 12)))
}

// Mapa de indicadores de una atestación, con compat: si sólo trae `rating`
// (cliente viejo), lo expone como { confianza: rating }.
/**
 * @param {Partial<Attestation>} a
 * @returns {Indicators}  lo que trae (quien lo lee igual mira que cada valor sea número)
 */
function attIndicators (a) {
  if (a.indicators && typeof a.indicators === 'object') return a.indicators
  if (typeof a.rating === 'number') return { confianza: a.rating }
  return {}
}
/** @param {Partial<Attestation>} a */
function attTrust (a) {
  const ind = attIndicators(a)
  return typeof ind.confianza === 'number' ? ind.confianza : null
}

/**
 * MIS indicadores sobre un sujeto, FUSIONADOS a partir de sus atestaciones.
 *
 * El registro guarda UNA atestación por eje (`rate` emite un registro firmado
 * por canal, y el servidor explota también los paquetes legacy al leer), así que
 * cada atestación trae un `indicators` de UNA sola clave. Quedarse con la
 * primera (`attestations.find(a => a.issuer === me)`) devuelve un solo eje y
 * pierde el resto — de ahí este helper: es la ÚNICA forma correcta de releer lo
 * que yo califiqué, y evita que cada app rehaga la fusión a mano.
 *
 * Compara el emisor con `samePubkey` (un JWK serializado no es canónico: el
 * orden de claves no está garantizado y una respuesta puede mezclar las
 * serializaciones de la tabla nueva y la legacy).
 *
 * @param {Attestation[]} attestations  las de `getRatings(subject).attestations`
 * @param {string} me  mi pubkey (JWK serializado)
 * @returns {Record<string, number>} p.ej. { confianza: 5, afinidad: 5 } — {} si no califiqué
 */
export function myIndicators (attestations, me) {
  if (!Array.isArray(attestations) || !me) return {}
  /** @type {Record<string, number>} */
  const out = {}
  for (const a of attestations) {
    if (!a || typeof a.issuer !== 'string' || !samePubkey(a.issuer, me)) continue
    for (const [k, v] of Object.entries(attIndicators(a))) {
      if (typeof v === 'number') out[k] = v
    }
  }
  return out
}

/**
 * Fábrica de la función de CREDIBILIDAD transitiva anclada en el observador.
 * La comparten `aggregateTrust`, `credibilityOf` y `rankQuestions`, para que el
 * mismo motor anti-sybil ("1 de tu red > millones de desconocidos") pondere
 * tanto valores de calificación como conteos de respuestas.
 *
 * Devuelve `credibility(pk, depth=1, visited=Set)` → [0,1], con su propio cache.
 * Un emisor con confianza directa `trustOf(pk)>0` vale eso; si no, se camina el
 * grafo (quién, de tu red, avala a pk), anclado SIEMPRE en `confianza`, con
 * decaimiento por salto y tope `maxDepth`; por debajo de eso vale 0.
 *
 * @param {{ trustOf?: AggregateConfig['trustOf'], fetchRatings?: FetchRatings, myPubkey?: string | null,
 *           maxDepth?: number, decay?: number }} o  `trustOf` y `fetchRatings` hacen falta (si no, lanza)
 * @returns {Credibility}
 */
function makeCredibility ({ trustOf, fetchRatings, myPubkey = null, maxDepth = 2, decay = 0.5 }) {
  if (typeof trustOf !== 'function') throw new Error('makeCredibility: trustOf is required')
  if (typeof fetchRatings !== 'function') throw new Error('makeCredibility: fetchRatings is required')
  /** @type {Map<string, number>} */
  const credCache = new Map() // issuerId -> credibility
  // Una flecha y no una función declarada: así el tipo sabe que `trustOf` y `fetchRatings`
  // ya pasaron las comprobaciones de arriba.
  /** @type {Credibility} */
  const credibility = async (pk, depth = 1, visited = new Set()) => {
    const id = pubkeyId(pk)
    if (credCache.has(id)) return /** @type {number} */ (credCache.get(id))
    if (myPubkey && samePubkey(pk, myPubkey)) { credCache.set(id, 1); return 1 }
    const direct = await trustOf(pk)
    if (direct != null && direct > 0) { credCache.set(id, direct); return direct }
    if (depth >= maxDepth) { credCache.set(id, 0); return 0 }
    // Transitiva: ¿quién, de los que YO podría rastrear, avala a pk?
    let best = 0
    /** @type {Attestation[]} */
    let atts = []
    try { atts = await fetchRatings(pk) } catch (_) { atts = [] }
    for (const a of atts) {
      if (!a || typeof a.issuer !== 'string') continue
      const iid = pubkeyId(a.issuer)
      if (iid === id || visited.has(iid)) continue
      const cIssuer = await credibility(a.issuer, depth + 1, new Set(visited).add(iid))
      if (cIssuer <= 0) continue
      // La credibilidad transitiva se ancla SIEMPRE en confianza (el ancla anti-sybil).
      const conf = attTrust(a)
      const contribution = cIssuer * clamp01((conf ?? 0) / 5)
      if (contribution > best) best = contribution
    }
    const v = decay * best
    credCache.set(id, v)
    return v
  }
  return credibility
}

/**
 * PUENTE vault ↔ registro. Integración de 1 línea para cualquier app del
 * ecosistema que ya use el web-of-trust local del vault. Cablea `trustOf`
 * automáticamente desde `identity.getRatingsForSubject` (mi confianza directa),
 * y publica al registro cuando calificás (manteniendo local + nube en sync).
 *
 * `identity` = instancia conectada de `@dotrino/identity`
 * (debe exponer `me.publickey`, `signData(data)->{signature,publickey}` y
 * `getRatingsForSubject(pk)->{mine,endorsements}`). El paquete NO depende de
 * identity: se la inyectás (duck-typing).
 *
 * @param {import('./types.js').VaultIdentity} identity
 * @param {{ baseUrl?: string, fetch?: typeof fetch }} [opts]
 * @returns {import('./types.js').VaultReputation}
 */
export function createVaultReputation (identity, { baseUrl, fetch: f } = {}) {
  if (!identity || typeof identity.signData !== 'function') {
    throw new Error('dotrino-reputation: a connected identity instance is required')
  }
  /**
   * Quién califica. Con ACTA DE PERFIL, quien opina es la PERSONA —su `profileId`—, no el
   * aparato desde el que lo hace: así una calificación tuya cuenta igual la hagas desde el
   * PC o el celular, y tu reputación no se fragmenta en una por dispositivo.
   * Sin acta (o si el perfil aún no existe), la pubkey de siempre.
   */
  const myPubkey = async () => {
    try {
      const m = await identity.myMembership?.()
      if (m?.inProfile && m.profileId) return m.profileId
    } catch (_) {}
    return (identity.me && identity.me.publickey) || null
  }

  const client = createReputationClient({
    // EL PAQUETE ENTERO, no solo la firma. Aplanarlo a texto tiraba `publickey` y `chain`,
    // así que el registro no podía comprobar que este aparato habla por esta identidad y
    // respondía 401 a todo lo que se firmara desde un segundo aparato.
    signData: (data) => identity.signData(data),
    getPublicKeyJwk: async () => {
      const pk = await myPubkey()
      if (!pk) throw new Error('dotrino-reputation: the vault has no pubkey (connected?)')
      return pk
    },
    baseUrl,
    fetch: f
  })

  // Mi confianza directa en pk, desde el web-of-trust LOCAL: 0..1, o null si no
  // tengo opinión propia. (Para mí mismo, aggregateTrust ya asigna 1 vía myPubkey.)
  /**
   * @param {string} pk
   * @returns {Promise<number | null>}
   */
  async function trustOf (pk) {
    try {
      const r = await identity.getRatingsForSubject(pk)
      const rating = r && r.mine && typeof r.mine.rating === 'number' ? r.mine.rating : null
      return rating == null ? null : Math.max(0, Math.min(1, rating / 5))
    } catch (_) { return null }
  }

  /**
   * Califica a un peer. `valueOrIndicators` puede ser:
   *  - un número (0..5) → confianza (compat), o
   *  - un mapa { confianza: 5, afinidad: 3, ... } (multiindicador).
   * Guarda la CONFIANZA en el vault local (web-of-trust) y atesta el mapa
   * completo, firmado, en el registro.
   * @param {string} subject
   * @param {number | Indicators} valueOrIndicators
   * @param {{ notes?: string, receipt?: Receipt }} [opts]
   */
  async function rate (subject, valueOrIndicators, { notes, receipt } = {}) {
    const indicators = typeof valueOrIndicators === 'number'
      ? { confianza: valueOrIndicators }
      : (valueOrIndicators || {})
    // El vault local solo guarda confianza (es el eje del web-of-trust / trustOf),
    // y SÓLO para perfiles: `trustOf` pondera emisores, que siempre son perfiles;
    // un dominio/handle no debe entrar al libro de peers local.
    if (isJwk(subject) && typeof indicators.confianza === 'number') {
      try { if (typeof identity.setRating === 'function') await identity.setRating(subject, indicators.confianza, notes) } catch (_) {}
    }
    // Modelo nuevo: cada indicador = un registro independiente (op 'rate' por canal).
    const channels = Object.keys(indicators)
    const results = await Promise.all(channels.map(ch =>
      client.rate({ subject, channel: ch, value: indicators[ch], notes, receipt }).catch(e => ({ error: e }))
    ))
    const ok = results.every(r => r && 'ok' in r && r.ok)
    const txBound = results.some(r => r && 'txBound' in r && r.txBound)
    return { ok, txBound }
  }
  /**
   * Califica UN canal independiente (p.ej. 'fairplay').
   * @param {string} subject
   * @param {string} channel
   * @param {number} value
   * @param {{ notes?: string, receipt?: Receipt }} [opts]
   */
  function rateChannel (subject, channel, value, opts = {}) { return client.rate({ subject, channel, value, ...opts }) }

  /**
   * Reputación de un peer ponderada por MI web-of-trust (anti-sybil). Para el badge.
   * @param {string} subject
   * @param {Partial<AggregateConfig>} [opts]
   */
  async function reputationOf (subject, opts = {}) {
    return client.aggregateTrust(subject, { trustOf, myPubkey: (await myPubkey()) ?? undefined, ...opts })
  }

  /**
   * MIS indicadores sobre `subject`, ya fusionados → { confianza: 5, afinidad: 5 }.
   * Para repoblar mis propios controles (estrellas) al abrir/recargar. Usalo en
   * vez de leer `getRatings(...).attestations` a mano: cada atestación trae UN
   * solo eje (ver `myIndicators`).
   * @param {string} subject
   */
  async function myIndicatorsFor (subject) {
    const me = await myPubkey()
    if (!me) return {}
    const { attestations } = await client.getRatings(subject)
    return myIndicators(attestations, me)
  }

  // ELO: consultar el de un jugador y publicar un resultado co-firmado.
  // Indicadores derivados. eloOf devuelve {elo,games} por compat con consumidores.
  /**
   * @param {string} player
   * @param {string} indicator
   * @param {string} [scope]
   */
  async function derivedOf (player, indicator, scope) { return client.getDerived(player, indicator, scope) }
  /**
   * @param {string} player
   * @param {string} [scope]
   */
  async function eloOf (player, scope = 'chess') {
    const d = await client.getDerived(player, 'elo', scope)
    return d ? { elo: d.value, games: d.count } : null
  }
  /** @param {CoSignedEvent} coSigned */
  function reportResult (coSigned) { return client.reportEvent(coSigned) }

  // Preguntas/respuestas + credibilidad, pre-cableados con MI web-of-trust.
  /**
   * @param {string} pk
   * @param {Partial<AggregateConfig>} [opts]
   */
  async function credibilityOf (pk, opts = {}) { return client.credibilityOf(pk, { trustOf, myPubkey: (await myPubkey()) ?? undefined, ...opts }) }
  /**
   * @param {string} subject
   * @param {string} text
   */
  function postQuestion (subject, text) { return client.postQuestion({ subject, text }) }
  /**
   * @param {string} questionId
   * @param {string} text
   */
  function answer (questionId, text) { return client.postAnswer({ questionId, text }) }
  /** @param {string} subject */
  function getQuestions (subject) { return client.getQuestions(subject) }
  /** @param {string} questionId */
  function getAnswers (questionId) { return client.getAnswers(questionId) }
  /**
   * @param {string} subject
   * @param {Partial<AggregateConfig>} [opts]
   */
  async function rankQuestions (subject, opts = {}) { return client.rankQuestions(subject, { trustOf, myPubkey: (await myPubkey()) ?? undefined, ...opts }) }
  /**
   * @param {string} questionId
   * @param {string} [subject]
   */
  function removeQuestion (questionId, subject) { return client.removeQuestion({ questionId, subject }) }
  /** @param {string} questionId */
  function removeAnswer (questionId) { return client.removeAnswer({ questionId }) }
  /**
   * @param {string} subject
   * @param {string} channel
   */
  function removeChannel (subject, channel) { return client.removeChannel({ subject, channel }) }

  return {
    client, trustOf, rate, reputationOf, myIndicatorsFor,
    getRatings: client.getRatings,
    removeRating: client.removeRating,
    removeChannel,
    rateChannel, eloOf, derivedOf, reportResult,
    credibilityOf, postQuestion, answer, getQuestions, getAnswers, rankQuestions,
    removeQuestion, removeAnswer,
    verify: client.verify, unverify: client.unverify, getVerifications: client.getVerifications
  }
}

// ----- util -----

/**
 * El JSON de la respuesta, o lanza con el `error` del registro.
 * @param {Response} res
 * @returns {Promise<any>}  la forma la da cada ruta del registro (ver los tipos de cada método)
 */
async function handle (res) {
  /** @type {any} */  // el JSON del registro, tal como llega
  let body = null
  try { body = await res.json() } catch (_) {}
  if (!res.ok) {
    const msg = (body && body.error) || `HTTP ${res.status}`
    throw new Error(`dotrino-reputation: ${msg}`)
  }
  return body
}

/** @param {number} n */
function clamp01 (n) { return Math.max(0, Math.min(1, n)) }
/** @param {number} n */
function round3 (n) { return Math.round(n * 1000) / 1000 }

/**
 * Compara dos pubkeys JWK string por sus componentes (x,y), ignorando orden de claves.
 * Lo que no sea un JWK se compara tal cual.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function samePubkey (a, b) {
  try {
    const ja = JSON.parse(a), jb = JSON.parse(b)
    return ja.x === jb.x && ja.y === jb.y && ja.crv === jb.crv
  } catch (_) { return a === b }
}

/**
 * Identificador estable de una pubkey (para dedup/cycle-detection en el cliente).
 * Lo que no sea un JWK vale su propio texto.
 * @param {string} jwkString
 * @returns {string}
 */
export function pubkeyId (jwkString) {
  try {
    const j = JSON.parse(jwkString)
    return `${j.crv}:${j.x}:${j.y}`
  } catch (_) { return String(jwkString) }
}
