import {
  check,
  pipe,
  rawTransform,
  unknown,
  type BaseIssue,
  type BaseSchema,
  type Config,
} from "valibot";

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export const DEFAULT_MAX_JSON_DEPTH = 64;

export class UnsafeJsonKeyError extends Error {
  readonly forbiddenKey: string;

  constructor(key: string) {
    super(`Forbidden prototype-polluting key '${key}' is not allowed in JSON payloads.`);
    this.name = "UnsafeJsonKeyError";
    this.forbiddenKey = key;
  }
}

export class JsonNestingDepthError extends Error {
  readonly maxDepth: number;

  constructor(maxDepth: number) {
    super(`JSON nesting depth exceeds maximum allowed depth (${maxDepth}).`);
    this.name = "JsonNestingDepthError";
    this.maxDepth = maxDepth;
  }
}

/**
 * Checks whether a key name is a prototype-pollution vector (`__proto__`, `constructor`, `prototype`).
 */
export function isForbiddenObjectKey(key: string): boolean {
  return FORBIDDEN_OBJECT_KEYS.has(key);
}

/**
 * Linear O(N) pre-scanner rejecting JSON inputs whose object/array nesting exceeds `maxDepth`
 * before V8's recursive `JSON.parse` can throw `RangeError: Maximum call stack size exceeded`.
 * Correctly ignores brackets inside JSON string literals and handles escape sequences.
 */
export function assertSafeJsonNestingDepth(
  jsonText: string,
  maxDepth = DEFAULT_MAX_JSON_DEPTH,
): void {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonText.length; i += 1) {
    const code = jsonText.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (code === 0x5c) {
        // '\'
        escaped = true;
      } else if (code === 0x22) {
        // '"'
        inString = false;
      }
      continue;
    }

    if (code === 0x22) {
      inString = true;
      continue;
    }

    if (code === 0x7b || code === 0x5b) {
      // '{' or '['
      depth += 1;
      if (depth > maxDepth) {
        throw new JsonNestingDepthError(maxDepth);
      }
    } else if (code === 0x7d || code === 0x5d) {
      // '}' or ']'
      if (depth > 0) {
        depth -= 1;
      }
    }
  }
}

/**
 * Parses a JSON string with:
 * 1. An O(N) nesting-depth pre-guard (`maxDepth = 64`) preventing recursive stack overflow.
 * 2. A prototype-pollution-safe reviver rejecting `__proto__`, `constructor`, and `prototype` keys.
 */
export function safeJsonParse(jsonText: string, maxDepth = DEFAULT_MAX_JSON_DEPTH): unknown {
  assertSafeJsonNestingDepth(jsonText, maxDepth);
  return JSON.parse(jsonText, (key, value: unknown) => {
    if (key !== "" && FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new UnsafeJsonKeyError(key);
    }
    return value;
  });
}

/**
 * Recursively checks an already-parsed JavaScript value for own prototype-polluting keys
 * (`__proto__`, `constructor`, `prototype`) on BOTH plain objects and arrays (including array
 * expando properties), with bounded depth and cycle detection.
 */
export function hasUnsafeOwnKeys(value: unknown, maxDepth = DEFAULT_MAX_JSON_DEPTH): boolean {
  const seen = new WeakSet<object>();

  function walk(node: unknown, depth: number): boolean {
    if (node === null || typeof node !== "object") {
      return false;
    }
    if (depth > maxDepth) {
      return true;
    }
    if (seen.has(node)) {
      return false;
    }
    seen.add(node);

    const keys = Object.getOwnPropertyNames(node);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i]!;
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        return true;
      }
      if (Array.isArray(node) && key === "length") {
        continue;
      }
      const child = (node as Record<string, unknown>)[key];
      if (walk(child, depth + 1)) {
        return true;
      }
    }

    return false;
  }

  return walk(value, 0);
}

/**
 * Wraps a Valibot v1 schema so prototype-polluting own keys (`__proto__`, `constructor`, `prototype`)
 * anywhere in the raw input (root, nested objects, or array expandos) are rejected BEFORE `object()`,
 * `looseObject()`, or `variant()` strips unknown keys. Preserves full Standard Schema v1 (`~standard`),
 * `safeParse()`, `parse()`, exact `InferInput`/`InferOutput`, and nested issue paths.
 */
export function withSafeKeysPreCheck<TInput, TOutput>(
  schema: BaseSchema<TInput, TOutput, BaseIssue<unknown>>,
  message = "Payload must not contain forbidden prototype-polluting keys.",
): BaseSchema<TInput, TOutput, BaseIssue<unknown>> {
  return pipe(
    unknown(),
    check((raw) => !hasUnsafeOwnKeys(raw), message),
    rawTransform(({ dataset, config }) => {
      const result = schema["~run"](
        { value: dataset.value },
        config as Config<BaseIssue<unknown>>,
      );
      if (result.issues) {
        (dataset as { issues?: unknown }).issues = result.issues;
        (dataset as { typed?: boolean }).typed = false;
        return dataset.value as TOutput;
      }
      return result.value as TOutput;
    }),
  ) as unknown as BaseSchema<TInput, TOutput, BaseIssue<unknown>>;
}
