/**
 * Opening a capture in the Wireshark app (pure): where Wireshark may be and
 * the command line that opens it on the viewer's capture, filter and packet.
 * Adapted from Crumbs' "Open in Wireshark", an escape hatch for what the
 * viewer doesn't do.
 */
import * as path from "node:path";

export interface WiresharkWhere {
  platform: string;
  /** PROGRAMFILES and friends (Windows). */
  env: Record<string, string | undefined>;
  home: string;
  /** The folders on PATH, in order. */
  pathDirs: string[];
}

/** Wireshark's program name on `platform`. */
export function wiresharkProgram(platform: string): string {
  return platform === "win32" ? "Wireshark.exe" : platform === "darwin" ? "Wireshark" : "wireshark";
}

/**
 * Where Wireshark may be, most likely first: beside the tshark the viewer
 * uses (one install), then PATH, then the usual install folders. Duplicates
 * are dropped; the caller takes the first that exists.
 */
export function wiresharkCandidates(
  tsharkPath: string | undefined,
  where: WiresharkWhere,
): string[] {
  const paths = where.platform === "win32" ? path.win32 : path.posix;
  const program = wiresharkProgram(where.platform);
  const found: string[] = [];
  if (tsharkPath) {
    found.push(paths.join(paths.dirname(tsharkPath), program));
  }
  // Linux packages and Homebrew's cask link it as lower-case "wireshark".
  const names = where.platform === "win32" ? [program] : [...new Set([program, "wireshark"])];
  for (const dir of where.pathDirs) {
    if (dir) {
      found.push(...names.map((name) => paths.join(dir, name)));
    }
  }
  if (where.platform === "win32") {
    for (const key of ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]) {
      const root = where.env[key] ?? where.env[key.toUpperCase()];
      if (root) {
        found.push(paths.join(root, "Wireshark", program));
      }
    }
    found.push("C:\\Program Files\\Wireshark\\Wireshark.exe");
  } else if (where.platform === "darwin") {
    found.push(
      "/Applications/Wireshark.app/Contents/MacOS/Wireshark",
      paths.join(where.home, "Applications", "Wireshark.app", "Contents", "MacOS", "Wireshark"),
    );
  } else {
    found.push("/usr/bin/wireshark", "/usr/local/bin/wireshark", "/snap/bin/wireshark");
  }
  return [...new Set(found)];
}

/**
 * The program a `pcapViewer.wiresharkPath` setting (or a picked file) names:
 * quotes dropped, `~` expanded, an app bundle or a folder taken to the
 * Wireshark inside (as `tsharkFileFor` does for tshark).
 */
export function wiresharkFileFor(
  input: string,
  where: { platform: string; home: string; isDirectory: (p: string) => boolean },
): string {
  const paths = where.platform === "win32" ? path.win32 : path.posix;
  let file = input.trim();
  const quoted = /^(["'])(.*)\1$/.exec(file);
  if (quoted) {
    file = quoted[2].trim();
  }
  if (file === "~" || /^~[\\/]/.test(file)) {
    file = paths.join(where.home, file.slice(1));
  }
  if (where.platform === "darwin" && /\.app\/?$/i.test(file)) {
    return paths.join(file, "Contents", "MacOS", "Wireshark");
  }
  if (file && where.isDirectory(file)) {
    return paths.join(file, wiresharkProgram(where.platform));
  }
  return file;
}

/**
 * Why Wireshark can't open the capture, or null: like tshark, it reads only
 * files on disk, and a capture from another file system (`vsls:`, an archive)
 * has no path it could read (`Uri.fsPath` still gives one).
 */
export function wiresharkCaptureProblem(scheme: string, name: string): string | null {
  return scheme === "file"
    ? null
    : `${name} isn't a file on disk (${scheme}:), and Wireshark can only open files. Open a copy of it, then open the copy in Wireshark.`;
}

/**
 * Wireshark's arguments: the profile first (`-C`, as for tshark), the
 * capture, the viewer's display filter (`-Y`) and the selected packet
 * (`-g`, "go to packet").
 */
export function wiresharkArgs(options: {
  capture: string;
  filter?: string;
  frame?: number | null;
  profile?: string;
}): string[] {
  const args: string[] = [];
  if (options.profile) {
    args.push("-C", options.profile);
  }
  args.push("-r", options.capture);
  const filter = options.filter?.trim();
  if (filter) {
    args.push("-Y", filter);
  }
  if (options.frame && Number.isInteger(options.frame) && options.frame > 0) {
    args.push("-g", String(options.frame));
  }
  return args;
}
