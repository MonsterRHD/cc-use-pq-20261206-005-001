import { MAX_SAMPLES, manifestDigest } from '../wire/envelope.js';
import { SEAL_SLOT, sealCount } from './intake.js';

function missingRanges(expected, samples) {
  const ranges = [];
  let next = 0;
  for (const sample of samples) {
    if (sample.slot > next) {
      ranges.push({ from: next, through: sample.slot - 1 });
    }
    next = sample.slot + 1;
  }
  if (next < expected) {
    ranges.push({ from: next, through: expected - 1 });
  }
  return ranges;
}

export function summarizeConditions(leg, policy, samples) {
  let minimumTemperature = null;
  let maximumTemperature = null;
  let minimumHumidity = null;
  let maximumHumidity = null;
  let previousTime = leg.startsAt;
  let largestGapMs = 0;
  let gapAfterSlot = null;
  let reversedAtSlot = null;
  let firstTemperatureBreach = null;
  let firstHumidityBreach = null;
  for (const sample of samples) {
    const { capturedAt, payload } = JSON.parse(sample.wire).statement;
    const { temperatureMilliC: temperature, humidityMilliPct: humidity } = payload;
    minimumTemperature = minimumTemperature === null ? temperature : Math.min(minimumTemperature, temperature);
    maximumTemperature = maximumTemperature === null ? temperature : Math.max(maximumTemperature, temperature);
    minimumHumidity = minimumHumidity === null ? humidity : Math.min(minimumHumidity, humidity);
    maximumHumidity = maximumHumidity === null ? humidity : Math.max(maximumHumidity, humidity);
    if (temperature < policy.minTemperatureMilliC || temperature > policy.maxTemperatureMilliC) {
      firstTemperatureBreach ??= sample.slot;
    }
    if (humidity < policy.minHumidityMilliPct || humidity > policy.maxHumidityMilliPct) {
      firstHumidityBreach ??= sample.slot;
    }
    if (capturedAt < previousTime) {
      reversedAtSlot ??= sample.slot;
    }
    const gap = capturedAt - previousTime;
    if (gap > largestGapMs) {
      largestGapMs = gap;
      gapAfterSlot = sample.slot === 0 ? null : sample.slot - 1;
    }
    previousTime = capturedAt;
  }
  if (leg.endsAt - previousTime > largestGapMs) {
    largestGapMs = leg.endsAt - previousTime;
    gapAfterSlot = samples.at(-1)?.slot ?? null;
  }
  const breaches = [];
  if (reversedAtSlot !== null) breaches.push({ code: 'non_monotonic_capture', slot: reversedAtSlot });
  if (largestGapMs > policy.maxGapMs) breaches.push({ code: 'observation_gap', afterSlot: gapAfterSlot });
  if (firstTemperatureBreach !== null) breaches.push({ code: 'temperature_outside_policy', slot: firstTemperatureBreach });
  if (firstHumidityBreach !== null) breaches.push({ code: 'humidity_outside_policy', slot: firstHumidityBreach });
  return {
    minimumTemperature,
    maximumTemperature,
    minimumHumidity,
    maximumHumidity,
    largestGapMs,
    breaches,
  };
}

export function evaluateLeg(ledger, shipment, leg) {
  const seal = ledger.canonicalAt(shipment.id, leg.id, SEAL_SLOT);
  const samples = ledger.canonicalThrough(shipment.id, leg.id, 0, MAX_SAMPLES - 1);
  const review = ledger.review(shipment.id, leg.id);
  const quarantined = ledger.quarantine(shipment.id, leg.id);
  const unrestored = ledger.unrestoredIntake(shipment.id, leg.id);
  return evaluateEvidence(shipment.policy, leg, { seal, samples, review, quarantined, unrestored });
}

export function evaluateEvidence(policy, leg, { seal, samples, review, quarantined, unrestored = [] }) {
  const unrestoredSeal = unrestored.find((mark) => mark.slot === SEAL_SLOT) ?? null;
  const declaredCount = sealCount(seal) ?? unrestoredSeal?.declared_count ?? null;
  const missing = declaredCount === null ? [] : missingRanges(declaredCount, samples);
  const complete = Boolean(seal) && declaredCount !== null && !missing.length && samples.length === declaredCount;
  const declaredManifest = seal ? JSON.parse(seal.wire).statement.payload.manifest : null;
  const actualManifest = complete ? manifestDigest(samples.map((sample) => sample.digest)) : null;
  const manifestMatches = complete ? actualManifest === declaredManifest : null;
  const conditions = complete && manifestMatches ? summarizeConditions(leg, policy, samples) : null;
  const reasons = [];
  if (quarantined) reasons.push(quarantined.code);
  if (unrestored.length) reasons.push('evidence_unrestored');
  if (!seal && !unrestoredSeal) reasons.push('awaiting_seal');
  if (seal && !complete) reasons.push('awaiting_samples');
  if (manifestMatches === false) reasons.push('manifest_mismatch');
  if (conditions) reasons.push(...conditions.breaches.map(({ code }) => code));
  const verifiable = !quarantined && manifestMatches === true;
  if (verifiable && review?.decision === 'hold') reasons.push('review_hold');
  if (verifiable && !review) reasons.push('awaiting_review');
  return {
    legId: leg.id,
    evidence: {
      sealDigest: seal?.digest ?? unrestoredSeal?.digest ?? null,
      sampleCount: samples.length,
      declaredCount,
      missing,
      unrestored: unrestored.map((mark) => ({ slot: mark.slot, digest: mark.digest, receivedAt: mark.received_at })),
      declaredManifest,
      actualManifest,
      manifestMatches,
    },
    quarantine: quarantined ? {
      code: quarantined.code,
      digest: quarantined.triggering_digest,
      recordedAt: quarantined.recorded_at,
    } : null,
    conditions,
    review,
    verifiable,
    eligible: reasons.length === 0,
    reasons,
  };
}

export function assessShipment(ledger, shipment) {
  const evaluations = shipment.legs.map((leg) => evaluateLeg(ledger, shipment, leg));
  return {
    evaluations,
    eligible: evaluations.every((evaluation) => evaluation.eligible),
    blockers: evaluations.filter((evaluation) => !evaluation.eligible)
      .map(({ legId, reasons }) => ({ legId, reasons })),
  };
}
