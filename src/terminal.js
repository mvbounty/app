/**
 * Terminal-safe rendering for untrusted remote text printed by the CLI.
 *
 * Remote data (audit findings, crawled pages, API responses) is written to a
 * terminal: strip ANSI/OSC escape sequences and replace C0/C1 control
 * characters (except newline and tab) so untrusted text cannot inject
 * escapes, overwrite lines, or smuggle 8-bit control sequences.
 */

// ESC sequences: CSI (`ESC [ ... m`), OSC (`ESC ] ... BEL|ST`), and 2-byte
// ESC sequences, plus their 8-bit C1 CSI form (`U+009B ... m`).
const ANSI_SEQUENCE = /(?:\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(?:\u0007|\u001B\\)?|\u001B[@-_]|\u009B[0-?]*[ -/]*[@-~])/g;

// C0 controls except tab (\u0009) and newline (\u000A), plus DEL and the
// complete C1 range (\u007F-\u009F). Carriage return is handled separately
// so CRLF becomes a normal newline while a bare CR cannot overwrite a line.
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;

export function safeText(value) {
  return String(value ?? '')
    .replace(/\r\n/g, '\n')
    .replace(ANSI_SEQUENCE, '')
    .replace(/\r/g, '?')
    .replace(CONTROL_CHARS, '?');
}

export function sanitizeConsoleArg(arg) {
  if (typeof arg === 'string') return safeText(arg);
  if (Array.isArray(arg)) return arg.map(sanitizeConsoleArg);
  if (arg && typeof arg === 'object' && Object.getPrototypeOf(arg) === Object.prototype) {
    return Object.fromEntries(Object.entries(arg).map(([key, value]) => [key, sanitizeConsoleArg(value)]));
  }
  return arg;
}
