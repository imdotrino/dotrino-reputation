/**
 * Las formas de datos del servidor del registro. Solo tipos.
 */

/** Mapa de indicadores: nombre (slug) → entero 0..5. */
export type Indicators = Record<string, number>

/** Un recibo co-firmado de transacción (lo valida `verifyReceipt`). */
export interface Receipt {
  a: string
  b: string
  ts: number
  sigA: string
  sigB: string
  signerA?: string
  chainA?: object[]
  signerB?: string
  chainB?: object[]
}

/** Lo que se guarda de una atestación multiindicador (modelo legacy, tabla `ratings`). */
export interface RatingRecord {
  issuerId: string
  subjectId: string
  issuer: string
  subject: string
  rating: number | null
  indicators: Indicators
  notes: string | null
  ts: number
  receipt: Receipt | null
  txBound: boolean
  signature: string
  updatedAt: number
}

/** Lo que se guarda de una atestación por canal (tabla `attestations`). */
export interface AttestationRecord {
  issuerId: string
  subjectId: string
  channel: string
  issuer: string
  subject: string
  value: number
  notes: string | null
  ts: number
  receipt: Receipt | null
  txBound: boolean
  signature: string
  updatedAt: number
}

/** Una atestación tal como se sirve en `GET /ratings`. */
export interface AttestationOut {
  issuer: string
  subject: string
  indicators: Indicators
  rating: number | undefined
  notes: string | undefined
  ts: number
  txBound: boolean
}

/** Un valor derivado (ELO…). */
export interface DerivedValue { value: number; count: number }

/** Un evento co-firmado ya validado, listo para guardar. */
export interface EventRecord {
  eventId: string
  indicator: string
  scope: string
  a: string
  b: string
  outcome: 'a' | 'b' | 'draw'
  ts: number
  sigA: string
  sigB: string
  aId: string
  bId: string
  now: number
}

export interface QuestionRecord {
  questionId: string
  subjectId: string
  subject: string
  issuerId: string
  issuer: string
  text: string
  ts: number
  signature: string
  updatedAt: number
}

export interface QuestionOut {
  questionId: string
  subject: string
  issuer: string
  text: string
  ts: number
  answerCount: number
}

export interface AnswerRecord {
  questionId: string
  issuerId: string
  issuer: string
  text: string
  ts: number
  signature: string
  updatedAt: number
}

export interface AnswerOut { issuer: string; text: string; ts: number }

/** Un computador de indicador derivado: valor inicial y cómo cambia con un resultado. */
export interface DerivedComputer {
  base: number
  step: (valA: number, valB: number, outcome: 'a' | 'b' | 'draw') => { a: number; b: number }
}

/** Clase de cubeta del limitador. */
export type RateClass = 'read' | 'write'
