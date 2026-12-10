// Strings in a scan or recon result come from the network environment (SSIDs,
// PTR/mDNS names, HTTP headers, whois fields) or from an imported file, so an
// attacker chooses their bytes. Reporters print them to a terminal, where C0
// and C1 control characters (ESC above all) can rewrite or hide output. They
// are stripped once here, where data enters a result, so no reporter has to.

const WHITESPACE_CONTROLS = /[\t\n\v\f\r\u0085]+/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/g;

/** Remove C0/C1 control characters; tabs and line breaks become one space. */
export function sanitise(value: string): string {
  return value.replace(WHITESPACE_CONTROLS, " ").replace(CONTROL_CHARS, "");
}

/**
 * Apply {@link sanitise} to every string in a JSON-shaped value (object keys
 * included), returning a copy. Non-string leaves pass through unchanged.
 */
export function sanitiseDeep<T>(value: T): T {
  if (typeof value === "string") return sanitise(value) as T;
  if (Array.isArray(value)) return value.map((v) => sanitiseDeep(v)) as T;
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value)) {
      out[sanitise(key)] = sanitiseDeep(v);
    }
    return out as T;
  }
  return value;
}
