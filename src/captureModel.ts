/**
 * Pure helpers for live capture and capture editing: file names, stop
 * conditions, and the time offsets and date-times typed in the editing
 * dialogs. Times are handled as nanoseconds (bigint) so offsets reach editcap
 * exactly, however large.
 */
import type { ExtcapArg, ExtcapValues } from "./extcapModel";
import { isCaptureFileName } from "./replayModel";
import { safeFileName } from "./settingsModel";

/** Stop conditions of a live capture (0 or absent: none). */
export interface CaptureLimits {
  packets?: number;
  seconds?: number;
  bytes?: number;
}

/** `pcapViewer.capture.stopAfter*` settings as capture_start's `limits`. */
export function captureLimits(
  packets: unknown,
  seconds: unknown,
  megabytes: unknown,
): CaptureLimits {
  const positive = (v: unknown) =>
    typeof v === "number" && Number.isFinite(v) && v > 0 ? v : undefined;
  const limits: CaptureLimits = {};
  const p = positive(packets);
  const s = positive(seconds);
  const mb = positive(megabytes);
  if (p) {
    limits.packets = Math.round(p);
  }
  if (s) {
    limits.seconds = s;
  }
  if (mb) {
    limits.bytes = Math.round(mb * 1_000_000);
  }
  return limits;
}

const pad = (n: number, width = 2) => String(n).padStart(width, "0");

/**
 * The file name of a new capture: "capture_eth0_2026-09-27_13-14-05.pcapng"
 * (interface labels made safe for any file system, at most three of them).
 */
/**
 * What a multi-select picker's Enter chose: the checked items, else the one
 * highlighted. Enter on an unchecked interface returned nothing, so Start
 * Capture ended without a word.
 */
export function checkedOrActive<T>(checked: readonly T[], active: T | undefined): T[] {
  return checked.length ? [...checked] : active === undefined ? [] : [active];
}

/**
 * The files of a workspace picker, capture files first (by name, as the
 * viewer's own file patterns), then the rest: the list is every file in the
 * workspace, alphabetical, so captures sat among the source files.
 */
export function captureFilesFirst<T>(
  files: readonly T[],
  name: (file: T) => string,
): { captures: T[]; others: T[] } {
  const captures: T[] = [];
  const others: T[] = [];
  for (const f of files) {
    (isCaptureFileName(name(f)) ? captures : others).push(f);
  }
  return { captures, others };
}

export function captureFileName(labels: string[], date: Date): string {
  const names = labels
    .slice(0, 3)
    .map((l) => safeFileName(l).replace(/[\s{}]+/g, "_"))
    .filter(Boolean);
  const more = labels.length > 3 ? "more" : "";
  const stamp =
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}_` +
    `${pad(date.getHours())}-${pad(date.getMinutes())}-${pad(date.getSeconds())}`;
  return `capture_${[...names, more].filter(Boolean).join("+")}_${stamp}.pcapng`.slice(0, 200);
}

const NS = 1_000_000_000n;
const UNIT_NS: Record<string, bigint> = {
  d: 86_400n * NS,
  h: 3_600n * NS,
  m: 60n * NS,
  s: NS,
  ms: 1_000_000n,
};

/** "12.5" → 12_500_000_000n (at most 9 decimals); undefined if it isn't a decimal. */
function decimalNs(text: string, unit: bigint = NS): bigint | undefined {
  const m = /^(\d*)(?:\.(\d*))?$/.exec(text);
  if (!m || (!m[1] && !m[2])) {
    return undefined;
  }
  const whole = BigInt(m[1] || "0") * unit;
  const digits = (m[2] ?? "").slice(0, 18);
  const frac = digits ? (BigInt(digits) * unit) / 10n ** BigInt(digits.length) : 0n;
  return whole + frac;
}

/**
 * A duration typed by the user, in nanoseconds: seconds ("-3600", "0.5"),
 * a clock ("1:30:00", "-0:00:01.5") or units ("1h 30m", "-2d", "1.5s",
 * "250ms"). Undefined if it can't be read.
 */
export function parseDuration(text: string): bigint | undefined {
  const t = text.trim().toLowerCase();
  const m = /^([+-]?)\s*(.+)$/.exec(t);
  if (!m) {
    return undefined;
  }
  const sign = m[1] === "-" ? -1n : 1n;
  const body = m[2].trim();
  let ns: bigint | undefined;
  if (/^[\d.]+$/.test(body)) {
    ns = decimalNs(body);
  } else if (/^\d+(:\d{1,2}){1,2}(\.\d*)?$/.test(body)) {
    const parts = body.split(":");
    const secs = decimalNs(parts.pop() ?? "0") ?? 0n;
    const [h, mm] = parts.length === 2 ? parts : ["0", parts[0]];
    ns = BigInt(h) * UNIT_NS.h + BigInt(mm) * UNIT_NS.m + secs;
  } else {
    const compact = body.replace(/\s+/g, "");
    const terms = [...compact.matchAll(/(\d+(?:\.\d*)?|\.\d+)(ms|d|h|m|s)/g)];
    if (!terms.length || terms.map((x) => x[0]).join("") !== compact) {
      return undefined;
    }
    ns = 0n;
    for (const [, value, unit] of terms) {
      const part = decimalNs(value, UNIT_NS[unit]);
      if (part === undefined) {
        return undefined;
      }
      ns += part;
    }
  }
  return ns === undefined ? undefined : sign * ns;
}

/**
 * Whether text lists packet ranges as Keep Packets takes them ("1-100, 250
 * 300-"): items split on commas and whitespace, like the backend's
 * `editing.parse_ranges`, each a number or a range, at least one. (One
 * regular expression for the whole list backtracked exponentially on
 * repeated spaces.)
 */
export function isFrameRanges(text: string): boolean {
  const items = text.split(/[,\s]+/).filter((item) => item !== "");
  return items.length > 0 && items.every((item) => /^\d+(-\d*)?$/.test(item));
}

/**
 * A packet number as typed: digits, with a leading "#" or thousands
 * separators ("1,234", "1 234") allowed; undefined for anything else
 * (Number() took "", "0x10" and "1e3"). Separators must group thousands:
 * stripping them anywhere read "1,2" as packet 12 (Codex review).
 */
export function parsePacketNumber(text: string): number | undefined {
  const typed = text.trim().replace(/^#\s*/, "");
  if (!/^\d+$/.test(typed) && !/^\d{1,3}(?:[,_'\s\u00a0\u202f]\d{3})+$/.test(typed)) {
    return undefined;
  }
  const digits = typed.replace(/\D/g, "");
  if (digits.length > 15) {
    return undefined;
  }
  const n = Number(digits);
  return n >= 1 ? n : undefined;
}

/**
 * What is wrong with a packet number being typed, for an input box's
 * validateInput: nothing for an empty box (the box opened with an error
 * before anything was typed), and no upper bound while `last` is unknown
 * (a capture still being read has more packets than it had at open).
 */
export function packetNumberProblem(
  text: string,
  last: number | undefined,
  not?: number,
): string | undefined {
  if (!text.trim()) {
    return undefined;
  }
  const n = parsePacketNumber(text);
  if (n === undefined) {
    return "Type a packet number, such as 42";
  }
  if (last !== undefined && n > last) {
    return last === 1
      ? "The capture has one packet: 1"
      : `The capture's packets are numbered 1 to ${last.toLocaleString("en-US")}`;
  }
  if (n === not) {
    return "That is the packet selected: type another one";
  }
  return undefined;
}

/** Nanoseconds as editcap's decimal seconds: "-3600.25", "0.000000001". */
export function nsToSeconds(ns: bigint): string {
  const negative = ns < 0n;
  const abs = negative ? -ns : ns;
  const whole = abs / NS;
  const frac = (abs % NS).toString().padStart(9, "0").replace(/0+$/, "");
  const text = frac ? `${whole}.${frac}` : `${whole}`;
  return negative && text !== "0" ? `-${text}` : text;
}

/** Epoch seconds (capinfos' float) as nanoseconds, to the microsecond it carries. */
export function epochNs(seconds: number): bigint {
  return BigInt(Math.round(seconds * 1_000_000)) * 1_000n;
}

/**
 * A date-time typed by the user, as epoch nanoseconds: "2026-09-27 13:14:05",
 * with "T" or a space, optional fractional seconds and zone ("Z", "+02:00");
 * without a zone it is local time. Undefined if it can't be read.
 */
export function parseDateTime(text: string): bigint | undefined {
  const m =
    /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?\s*(Z|[+-]\d{2}:?\d{2})?$/i.exec(
      text.trim(),
    );
  if (!m) {
    return undefined;
  }
  const [, y, mo, d, h, mi, s = "0", frac = "", zone] = m;
  const parts = [y, mo, d, h, mi, s].map(Number);
  let ms: number;
  if (zone) {
    ms = Date.UTC(parts[0], parts[1] - 1, parts[2], parts[3], parts[4], parts[5]);
    if (zone.toUpperCase() !== "Z") {
      const sign = zone.startsWith("-") ? -1 : 1;
      const digits = zone.slice(1).replace(":", "");
      ms -= sign * (Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2))) * 60_000;
    }
  } else {
    ms = new Date(parts[0], parts[1] - 1, parts[2], parts[3], parts[4], parts[5]).getTime();
  }
  const check = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2]));
  if (
    Number.isNaN(ms) ||
    check.getUTCMonth() !== parts[1] - 1 ||
    check.getUTCDate() !== parts[2] ||
    parts[3] > 23 ||
    parts[4] > 59 ||
    parts[5] > 59
  ) {
    return undefined;
  }
  return BigInt(ms) * 1_000_000n + BigInt(frac.padEnd(9, "0") || "0");
}

/** Epoch nanoseconds as a local date-time the user can edit: "2026-09-27 13:14:05.123456". */
export function formatDateTime(ns: bigint): string {
  const ms = Number(ns / 1_000_000n);
  const d = new Date(ms);
  const micros = ((ns % NS) + NS) % NS;
  const frac = micros.toString().padStart(9, "0").slice(0, 6).replace(/0+$/, "");
  return (
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}` +
    (frac ? `.${frac}` : "")
  );
}

/**
 * A point in time for "keep packets between": a date-time, or an offset from
 * the first packet ("+10s", "90", "1:00"). Epoch nanoseconds, or undefined.
 */
export function parseCaptureTime(text: string, firstPacketNs: bigint): bigint | undefined {
  const absolute = parseDateTime(text);
  if (absolute !== undefined) {
    return absolute;
  }
  const offset = parseDuration(text);
  return offset === undefined ? undefined : firstPacketNs + offset;
}

/** Capture to Files' own options, in the extcap form's shape. */
const FILE_OPTIONS: ExtcapArg[] = [
  ["switchMegabytes", "New file every … MB", "double", "A new file once this one is this big"],
  ["switchSeconds", "New file every … seconds", "unsigned", ""],
  ["switchPackets", "New file every … packets", "unsigned", ""],
  ["ring", "Ring buffer: keep the newest … files", "unsigned", "Older files are deleted"],
  ["stopAfter", "Stop after … files", "unsigned", ""],
  ["stopPackets", "Stop after … packets", "unsigned", ""],
  ["stopSeconds", "Stop after … seconds", "unsigned", ""],
].map(([call, display, type, tooltip], number) => ({
  number,
  call: `--${call}`,
  display,
  type,
  tooltip: tooltip || undefined,
  group: number < 4 ? "Files" : "Stop",
  required: false,
  mustexist: false,
  values: [],
}));
const FORMAT_OPTION: ExtcapArg = {
  number: 7,
  call: "--format",
  display: "File format",
  type: "selector",
  group: "Files",
  required: false,
  mustexist: false,
  values: [
    { value: "pcapng", display: "pcapng", default: true },
    { value: "pcap", display: "pcap (extcap helpers write pcapng)", default: false },
  ],
};

/** What capture_to_files needs from the form (sizes in bytes). */
export function fileParams(values: ExtcapValues): {
  format: string;
  files: Record<string, number>;
  limits: Record<string, number>;
} {
  const n = (key: string) => {
    const v = Number(values[`--${key}`] ?? "");
    return Number.isFinite(v) && v > 0 ? v : undefined;
  };
  const files: Record<string, number> = {};
  const mb = n("switchMegabytes");
  if (mb) {
    files.switchBytes = Math.round(mb * 1_000_000);
  }
  for (const key of ["switchSeconds", "switchPackets", "ring", "stopAfter"]) {
    const v = n(key);
    if (v) {
      files[key] = Math.round(v);
    }
  }
  const limits: Record<string, number> = {};
  if (n("stopPackets")) {
    limits.packets = Math.round(n("stopPackets") ?? 0);
  }
  if (n("stopSeconds")) {
    limits.seconds = n("stopSeconds") ?? 0;
  }
  return { format: values["--format"] === "pcap" ? "pcap" : "pcapng", files, limits };
}

export function fileCheck(values: ExtcapValues): string | undefined {
  const { files } = fileParams(values);
  const switches = files.switchBytes || files.switchSeconds || files.switchPackets;
  return (files.ring || files.stopAfter) && !switches
    ? "A ring buffer or a number of files needs a new file every so many MB, seconds or packets"
    : undefined;
}

/** Capture to Files' form: the file switching and stop options, then the format. */
export const FILE_ARGS: ExtcapArg[] = [...FILE_OPTIONS, FORMAT_OPTION];
