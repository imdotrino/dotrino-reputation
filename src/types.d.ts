/**
 * Las formas de datos de @dotrino/reputation. Solo tipos; `index.d.ts` las reexporta.
 */

/**
 * Lo que devuelve la firma de la bóveda (`id.signData`): el paquete, con quién firmó y la cadena
 * (vault >= 0.84). Un texto suelto es de un vault viejo: el cliente lo rechaza con un error.
 */
export type SignDataResult = { signature: string; publickey?: string; chain?: object[] } | string

export interface ReputationClientOptions {
  /** Firma de la bóveda (`id.signData`): el paquete firmado, con la cadena (vault >= 0.84). */
  signData: (data: object) => Promise<SignDataResult>
  getPublicKeyJwk: () => Promise<string>
  baseUrl?: string
  fetch?: typeof fetch
}

export interface Receipt {
  a: string
  b: string
  ts: number
  sigA: string
  sigB: string
}

export interface Attestation {
  subject: string
  issuer: string
  /** Mapa de indicadores { confianza, afinidad, ... }. */
  indicators: Record<string, number>
  /** Compat: = indicators.confianza si existe. */
  rating?: number
  notes?: string
  ts: number
  txBound: boolean
}

/** Mapa de indicadores: nombre (slug) → entero 0..5. `confianza` es el ancla anti-sybil. */
export type Indicators = Record<string, number>

export interface PublishRatingInput {
  subject: string
  /** Multiindicador: { confianza: 5, afinidad: 3, ... } */
  indicators?: Indicators
  /** Compat: equivale a indicators.confianza */
  rating?: number
  notes?: string
  receipt?: Receipt
  now?: number
}

export interface IndicatorScore {
  /** 0..1, o null si no hay fuentes confiables para este eje. */
  score: number | null
  confidence: number
  trustedCount: number
}

export interface AggregateConfig {
  /** Mi confianza en pk: 0..1, o null si no tengo opinión (1 para mí mismo). */
  trustOf: (pk: string) => Promise<number | null>
  fetchRatings?: (pk: string) => Promise<Attestation[]>
  myPubkey?: string
  maxDepth?: number
  decay?: number
  minCredibility?: number
}

export interface AggregateResult {
  /** Atajo = indicators.confianza.score (compat). */
  score: number | null
  confidence: number
  trustedCount: number
  rawCount: number
  txBoundCount: number
  /** Resultado POR INDICADOR (cada eje independiente, ponderado por confianza). */
  indicators: Record<string, IndicatorScore>
  samples: Array<{ issuer: string; indicators: Indicators; credibility: number; txBound: boolean; notes?: string }>
}

/** Una pregunta atada a un sujeto (firmada por su autor). */
export interface Question {
  questionId: string
  subject: string
  issuer: string
  text: string
  ts: number
  /** Conteo crudo de respuestas (señal débil; el orden real lo da rankQuestions). */
  answerCount: number
}

/** Una respuesta a una pregunta (firmada por su emisor). */
export interface Answer {
  issuer: string
  text: string
  ts: number
}

/** Pregunta con su peso anti-sybil (suma de credibilidad de quienes responden). */
export interface RankedQuestion {
  question: Question
  /** Suma de la credibilidad (anclada en tu red) de los respondedores. Clave de orden. */
  weight: number
  /** Nº de respondedores con credibilidad ≥ minCredibility (de tu red). */
  weightedAnswerers: number
  /** Nº de respondedores distintos (señal débil, incluye desconocidos). */
  rawAnswerCount: number
  /** Respuestas deduplicadas por emisor, ordenadas por credibilidad desc. */
  answers: Array<Answer & { credibility: number }>
}

/**
 * Un evento co-firmado de un indicador derivado: cada mitad con quién la firmó (el aparato) y la
 * cadena que lo ata a su identidad. Sin `signerA/B` ni `chainA/B` el cliente lanza.
 */
export interface CoSignedEvent {
  /** Lo que firman las dos partes. `aud` tiene que ser el `audience` de este cliente. */
  data: { op: 'event'; aud: string; indicator: string; scope: string; a: string; b: string; outcome: 'a' | 'b' | 'draw'; ts: number }
  sigA: string
  sigB: string
  signerA: string
  chainA: object[]
  signerB: string
  chainB: object[]
}

export type ReportEventResult = { ok: true; applied: boolean; indicator: string; scope: string; a: DerivedEntry; b: DerivedEntry }

export interface ReputationClient {
  /** Para quién firma este cliente (el origen de `baseUrl`): va dentro de lo que se firma. */
  readonly audience: string
  publishRating (input: PublishRatingInput): Promise<{ ok: true; txBound: boolean }>
  removeRating (input: { subject: string; now?: number }): Promise<{ ok: true }>
  /** Retira MI atestación de UN canal (des-calificar un eje). */
  removeChannel (input: { subject: string; channel: string; now?: number }): Promise<{ ok: true }>
  verify (input: { subject: string; channel: string; claim?: 'controls' | 'member'; now?: number }): Promise<{ ok: true }>
  unverify (input: { subject: string; verifier: string; channel: string; now?: number }): Promise<{ ok: true; removed: number }>
  getVerifications (subject: string): Promise<{ verifications: SignedVerification[] }>
  getRatings (subject: string): Promise<{ attestations: Attestation[] }>
  aggregateTrust (subject: string, cfg: AggregateConfig): Promise<AggregateResult>
  /** Credibilidad de la opinión de `pk` para MÍ en [0,1] (peso anti-sybil standalone). */
  credibilityOf (pk: string, cfg: AggregateConfig): Promise<number>
  /** Publica MI pregunta sobre un sujeto (firmada). */
  postQuestion (input: { subject: string; text: string; now?: number }): Promise<{ ok: true; questionId: string }>
  /** Publica/reemplaza MI respuesta a una pregunta (una por perfil). */
  postAnswer (input: { questionId: string; text: string; now?: number }): Promise<{ ok: true }>
  /** Preguntas crudas sobre un sujeto (memoizada). */
  getQuestions (subject: string): Promise<{ questions: Question[] }>
  /** Respuestas crudas a una pregunta (memoizada). */
  getAnswers (questionId: string): Promise<{ answers: Answer[] }>
  /** Retira MI pregunta (tombstone firmado; sólo el autor). */
  removeQuestion (input: { questionId: string; subject?: string; now?: number }): Promise<{ ok: true }>
  /** Retira MI respuesta a una pregunta. */
  removeAnswer (input: { questionId: string; now?: number }): Promise<{ ok: true }>
  /** Ordena las preguntas de un sujeto por credibilidad sumada de sus respondedores (anti-sybil). */
  rankQuestions (subject: string, cfg: AggregateConfig): Promise<RankedQuestion[]>
  /** Atestación de UN canal independiente (tipo "atestación"): {op:'rate', subject, issuer, channel, value 0..5, ts}. */
  rate (input: { subject: string; channel: string; value: number; notes?: string; receipt?: Receipt; now?: number }): Promise<{ ok: true; channel: string; txBound: boolean }>
  /** Evento co-firmado de un indicador DERIVADO (elo, …): {data:{op:'event',indicator,scope,a,b,outcome,ts}, sigA, sigB}. */
  reportEvent (input: CoSignedEvent): Promise<ReportEventResult>
  /** Valor derivado actual de un jugador (o null). */
  getDerived (player: string, indicator: string, scope?: string): Promise<DerivedEntry | null>
}

export interface DerivedEntry { value: number; count: number }
export interface EloEntry { elo: number; games: number }

export interface VaultReputation {
  client: ReputationClient
  /** Mi confianza directa en pk desde el web-of-trust local: 0..1, o null. */
  trustOf (pk: string): Promise<number | null>
  /** Califica a un peer: guarda confianza local + atesta el mapa firmado en el registro.
   *  `valueOrIndicators`: número (=confianza) o mapa { confianza, afinidad, ... }. */
  rate (subject: string, valueOrIndicators: number | Indicators, opts?: { notes?: string; receipt?: Receipt }): Promise<{ ok: boolean; txBound: boolean }>
  /** Reputación ponderada por MI web-of-trust (anti-sybil). Para el badge. */
  reputationOf (subject: string, opts?: Partial<AggregateConfig>): Promise<AggregateResult>
  getRatings (subject: string): Promise<{ attestations: Attestation[] }>
  removeRating (input: { subject: string; now?: number }): Promise<{ ok: true }>
  /** Califica un canal independiente (atestación), p.ej. 'fairplay'. */
  rateChannel (subject: string, channel: string, value: number, opts?: { notes?: string; receipt?: Receipt }): Promise<{ ok: true; channel: string; txBound: boolean }>
  /** Des-calificar un eje (retira mi atestación de ese canal). */
  removeChannel (subject: string, channel: string): Promise<{ ok: true }>
  verify: ReputationClient['verify']
  unverify: ReputationClient['unverify']
  getVerifications: ReputationClient['getVerifications']
  /** Credibilidad de `pk` para MÍ en [0,1], pre-cableada con mi web-of-trust. */
  credibilityOf (pk: string, opts?: Partial<AggregateConfig>): Promise<number>
  /**
   * MIS indicadores sobre `subject`, ya fusionados → { confianza: 5, afinidad: 5 }.
   * Para repoblar mis propios controles al abrir/recargar. Preferilo a leer
   * `getRatings(...).attestations` a mano: cada atestación trae UN solo eje.
   */
  myIndicatorsFor (subject: string): Promise<Record<string, number>>
  /** Publica mi pregunta sobre un sujeto. */
  postQuestion (subject: string, text: string): Promise<{ ok: true; questionId: string }>
  /** Responde una pregunta (una respuesta por perfil). */
  answer (questionId: string, text: string): Promise<{ ok: true }>
  getQuestions (subject: string): Promise<{ questions: Question[] }>
  getAnswers (questionId: string): Promise<{ answers: Answer[] }>
  /** Preguntas del sujeto ordenadas por credibilidad sumada de respondedores (anti-sybil). */
  rankQuestions (subject: string, opts?: Partial<AggregateConfig>): Promise<RankedQuestion[]>
  removeQuestion (questionId: string, subject?: string): Promise<{ ok: true }>
  removeAnswer (questionId: string): Promise<{ ok: true }>
  /** ELO del jugador en un scope (default 'chess') → {elo, games} | null. */
  eloOf (player: string, scope?: string): Promise<EloEntry | null>
  /** Valor de cualquier indicador derivado. */
  derivedOf (player: string, indicator: string, scope?: string): Promise<DerivedEntry | null>
  /** Publica un evento de indicador derivado co-firmado. */
  reportResult (coSigned: CoSignedEvent): Promise<ReportEventResult>
}

/** Instancia conectada de @dotrino/identity (duck-typed). */
export interface VaultIdentity {
  // `| null` no es cosmético: @dotrino/identity declara `me: Me | null` (sin vault
  // conectado no hay `me`). Sin el null, NINGUNA app en TypeScript podía pasar una
  // Identity real a createVaultReputation sin un error de tipos — el runtime
  // siempre estuvo bien (todo el paquete lee `me` con guardas), mentía el tipo.
  me?: { publickey?: string } | null
  /** Con acta de perfil, quién soy como PERSONA (`profileId`), no como aparato. */
  myMembership? (): Promise<{ inProfile?: boolean; profileId?: string } | null | undefined>
  signData (data: object): Promise<SignDataResult>
  getRatingsForSubject (pk: string): Promise<{ mine?: { rating?: number } | null; endorsements?: unknown[] }>
  setRating? (pk: string, rating: number, notes?: string): Promise<unknown>
}


/** Una verificación tal como la sirve el registro: el sobre firmado, sin el handle. */
export interface SignedVerification {
  data: { op: 'verify'; issuer: string; subject: string; channel: string; claim: 'controls' | 'member'; ts: number; aud: string }
  signature: string
  signer?: string
  chain?: unknown[]
}
