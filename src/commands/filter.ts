import * as vscode from "vscode";
import { packetNumberProblem, parsePacketNumber } from "../captureModel";
import type { PcapEditorProvider, PcapEditorSession } from "../pcapEditor";

/** Go to Packet's prompt: the range when the capture's last packet is known. */
function goToPrompt(last: number | undefined): string {
  return last === undefined
    ? "The packet's number (the capture is still being read)"
    : `The packet's number, 1 to ${last.toLocaleString("en-US")}`;
}

export function requireSession(provider: PcapEditorProvider): PcapEditorSession | undefined {
  const session = provider.activeSession;
  if (!session) {
    // (From the Command Palette or a key with no capture open: offer one.)
    const open = "Open File…";
    const sample = "Open Sample Capture";
    void vscode.window
      .showInformationMessage("Open a .pcap or .pcapng file in PCAP Lens first.", open, sample)
      .then((choice) =>
        choice
          ? vscode.commands.executeCommand(
              choice === open ? "pcapViewer.openFile" : "pcapViewer.openSample",
            )
          : undefined,
      );
  }
  return session;
}

export function registerFilterCommands(
  context: vscode.ExtensionContext,
  provider: PcapEditorProvider,
): void {
  context.subscriptions.push(
    vscode.commands.registerCommand("pcapViewer.applyFilter", async (expr?: unknown) => {
      const session = requireSession(provider);
      if (!session) {
        return;
      }
      if (typeof expr === "string") {
        session.applyFilter(expr);
        return;
      }
      const value = await vscode.window.showInputBox({
        title: "Apply Display Filter",
        prompt: "Wireshark display filter, e.g. tcp.port == 443 && ip.addr == 10.0.0.1",
        value: session.currentFilter,
        validateInput: async (text) =>
          text.trim() ? await session.validateFilter(text) : undefined,
      });
      if (value !== undefined) {
        session.applyFilter(value);
      }
    }),
    vscode.commands.registerCommand("pcapViewer.clearFilter", () =>
      requireSession(provider)?.applyFilter(""),
    ),
    vscode.commands.registerCommand("pcapViewer.goToPacket", async (frame?: unknown) => {
      const session = requireSession(provider);
      if (!session) {
        return;
      }
      if (typeof frame === "number") {
        session.goTo(frame);
        return;
      }
      const value = await vscode.window.showInputBox({
        title: "Go to Packet",
        prompt: goToPrompt(session.lastFrame),
        placeHolder: "Packet number",
        validateInput: (text) => packetNumberProblem(text, session.lastFrame),
      });
      const typed = value === undefined ? undefined : parsePacketNumber(value);
      if (typed !== undefined) {
        session.goTo(typed);
      }
    }),
    vscode.commands.registerCommand("pcapViewer.reload", () =>
      requireSession(provider)?.load("Reload"),
    ),
  );
}
