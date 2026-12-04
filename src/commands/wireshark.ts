/**
 * _PCAP: Open in Wireshark_: the Wireshark app on the active capture, with the
 * viewer's display filter, selected packet and Wireshark profile, for what
 * the viewer doesn't do (adapted from Crumbs).
 */
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as vscode from "vscode";
import type { PcapEditorProvider } from "../pcapEditor";
import { whereLabel } from "../remote";
import {
  wiresharkArgs,
  wiresharkCandidates,
  wiresharkCaptureProblem,
  wiresharkFileFor,
} from "../wiresharkApp";

const DOWNLOAD = "https://www.wireshark.org/download.html";
const SETTING = "wiresharkPath";

export interface OpenInWiresharkArgs {
  /** Instead of the viewer's filter ("" = none). */
  filter?: string;
  /** Instead of the selected packet. */
  frame?: number;
  /** Return the program and arguments without starting it (tests). */
  dryRun?: boolean;
}

export interface WiresharkLaunch {
  program: string;
  args: string[];
}

function isFile(file: string): boolean {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

function isDirectory(file: string): boolean {
  try {
    return fs.statSync(file).isDirectory();
  } catch {
    return false;
  }
}

/** The Wireshark to start: the setting's, else the first candidate on disk. */
export function findWireshark(tsharkPath: string | undefined): {
  program?: string;
  configured?: string;
} {
  const where = { platform: process.platform, home: os.homedir(), isDirectory };
  const configured = vscode.workspace.getConfiguration("pcapViewer").get<string>(SETTING, "");
  if (configured.trim()) {
    const program = wiresharkFileFor(configured, where);
    return { program: isFile(program) ? program : undefined, configured: program };
  }
  const candidates = wiresharkCandidates(tsharkPath || undefined, {
    ...where,
    env: process.env,
    pathDirs: (process.env.PATH ?? "").split(path.delimiter),
  });
  return { program: candidates.find(isFile) };
}

/** Ask for Wireshark's location (a file, or macOS's Wireshark.app) and keep it. */
async function locateWireshark(): Promise<string | undefined> {
  const picked = await vscode.window.showOpenDialog({
    title: "Locate Wireshark",
    openLabel: "Use This Wireshark",
    canSelectMany: false,
  });
  if (!picked?.[0]) {
    return undefined;
  }
  const program = wiresharkFileFor(picked[0].fsPath, {
    platform: process.platform,
    home: os.homedir(),
    isDirectory,
  });
  if (!isFile(program)) {
    void vscode.window.showErrorMessage(`Wireshark isn't at ${program}.`);
    return undefined;
  }
  await vscode.workspace
    .getConfiguration("pcapViewer")
    .update(SETTING, program, vscode.ConfigurationTarget.Global);
  return program;
}

function start(program: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, { detached: true, stdio: "ignore", shell: false });
    child.once("error", reject);
    child.once("spawn", () => {
      child.unref();
      resolve();
    });
  });
}

export async function openInWireshark(
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
  options: OpenInWiresharkArgs = {},
): Promise<WiresharkLaunch | undefined> {
  const session = provider.activeSession;
  if (!session) {
    void vscode.window.showInformationMessage("Open a capture first.");
    return undefined;
  }
  const problem = wiresharkCaptureProblem(
    session.uri.scheme,
    path.posix.basename(session.uri.path),
  );
  if (problem) {
    if (!options.dryRun) {
      const choice = await vscode.window.showWarningMessage(problem, "Open a Copy");
      if (choice === "Open a Copy") {
        void vscode.commands.executeCommand("pcapViewer.openCopy", session.uri);
      }
    }
    return undefined;
  }
  const found = findWireshark(session.tsharkPath);
  const configured = found.configured;
  let program = found.program;
  if (!program) {
    const message = configured
      ? `Wireshark isn't at ${configured} (the setting pcapViewer.wiresharkPath).`
      : "Wireshark wasn't found next to TShark, on PATH or in its usual install folders.";
    const choice = await vscode.window.showWarningMessage(
      message,
      "Locate Wireshark…",
      "Download Wireshark",
    );
    if (choice === "Download Wireshark") {
      void vscode.env.openExternal(vscode.Uri.parse(DOWNLOAD));
    }
    program = choice === "Locate Wireshark…" ? await locateWireshark() : undefined;
    if (!program) {
      return undefined;
    }
  }
  const args = wiresharkArgs({
    capture: session.uri.fsPath,
    filter: options.filter ?? session.currentFilter,
    frame: options.frame ?? session.selectedFrame,
    profile: session.wiresharkProfile,
  });
  if (options.dryRun) {
    return { program, args };
  }
  // In a remote window Wireshark starts on the remote machine: WSL can show
  // it (WSLg), SSH and containers usually have no screen for it.
  const remote = vscode.env.remoteName;
  if (remote && remote !== "wsl") {
    const go = await vscode.window.showWarningMessage(
      `Wireshark would start on ${whereLabel(remote)}, which may have no screen to show it on.`,
      "Start Anyway",
    );
    if (go !== "Start Anyway") {
      return undefined;
    }
  }
  try {
    await start(program, args);
    // Not its arguments: the capture's path and the filter can say too much.
    log.info(`started Wireshark (${program})`);
  } catch (err) {
    void vscode.window.showErrorMessage(
      `Wireshark didn't start (${program}): ${err instanceof Error ? err.message : String(err)}`,
    );
    return undefined;
  }
  return { program, args };
}

export function registerWiresharkCommands(
  context: vscode.ExtensionContext,
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
): void {
  context.subscriptions.push(
    vscode.commands.registerCommand("pcapViewer.openInWireshark", (args?: OpenInWiresharkArgs) =>
      openInWireshark(provider, log, args),
    ),
  );
}
