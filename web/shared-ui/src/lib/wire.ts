// SPDX-License-Identifier: Apache-2.0
import type { JsonObject, JsonValue } from '@bufbuild/protobuf';

/** Keys holding an opaque `google.protobuf.Struct`, where `null` is a value. */
const STRUCT_KEYS = new Set(['metadata', 'knobs']);

export function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * ProtoJSON treats `null` as "field not set", but the generated decoders
 * reject it for `repeated` fields, which older services send. So such keys are
 * dropped first. Opaque `Struct` values are left alone.
 */
export function stripNulls(value: unknown): JsonValue {
  if (Array.isArray(value)) return value.map(stripNulls);
  if (isObject(value)) {
    const out: JsonObject = {};
    for (const [key, v] of Object.entries(value)) {
      if (v === null || v === undefined) continue;
      out[key] = STRUCT_KEYS.has(key) ? (v as JsonValue) : stripNulls(v);
    }
    return out;
  }
  return value as JsonValue;
}
