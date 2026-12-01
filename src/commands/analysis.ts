import * as vscode from "vscode";
import { FOLLOW_COMMANDS, FOLLOW_LABELS, FollowPanel, FollowProto } from "../panels/followPanel";
import { FlowGraphPanel } from "../panels/flowGraphPanel";
import { HttpPanel, httpExchangeAsk } from "../panels/httpPanel";
import { ObjectsPanel } from "../panels/objectsPanel";
import { OverviewPanel } from "../panels/overviewPanel";
import { PacketPanel } from "../panels/packetPanel";
import { ReplayPanel } from "../panels/replayPanel";
import { StatsKind, StatsPanel } from "../panels/statsPanel";
import { packetNumberProblem, parsePacketNumber } from "../captureModel";
import { normalizeSequenceParams } from "../sequenceModel";
import { ComparePanel } from "../panels/comparePanel";
import { TcpGraphPanel } from "../panels/tcpGraphPanel";
import { VoipPanel } from "../panels/voipPanel";
import type { PcapEditorProvider } from "../pcapEditor";
import { requireSession } from "./filter";

const STATS_COMMANDS: Record<string, StatsKind> = {
  "pcapViewer.statistics.conversations": "conversations",
  "pcapViewer.statistics.endpoints": "endpoints",
  "pcapViewer.statistics.protocolHierarchy": "phs",
  "pcapViewer.statistics.ioGraph": "io",
  "pcapViewer.statistics.expertInfo": "expert",
  "pcapViewer.statistics.captureProperties": "properties",
  "pcapViewer.statistics.http": "http",
  "pcapViewer.statistics.dns": "dns",
  "pcapViewer.statistics.packetLengths": "plen",
  "pcapViewer.statistics.serviceResponseTime": "srt",
  "pcapViewer.statistics.sip": "sip",
  "pcapViewer.statistics.credentials": "credentials",
  "pcapViewer.statistics.ipv4": "ipv4",
  "pcapViewer.statistics.ipv6": "ipv6",
  "pcapViewer.statistics.multicast": "multicast",
  "pcapViewer.statistics.resolvedAddresses": "hosts",
  "pcapViewer.statistics.sctp": "sctp",
  "pcapViewer.statistics.httpRequests": "http_requests",
  "pcapViewer.statistics.dnsQueries": "dns_queries",
  "pcapViewer.statistics.tlsServers": "tls_servers",
};

/** Follow-stream and statistics commands (brief 4.5 and 4.6). */
export function registerAnalysisCommands(
  context: vscode.ExtensionContext,
  provider: PcapEditorProvider,
): void {
  const follow = async (proto?: FollowProto, frame?: number) => {
    const session = requireSession(provider);
    if (!session) {
      return;
    }
    const target = typeof frame === "number" ? frame : session.selectedFrame;
    if (target === null || target === undefined) {
      void vscode.window.showInformationMessage("Select a packet in the stream to follow first.");
      return;
    }
    let chosen = proto;
    if (!chosen) {
      const pick = await vscode.window.showQuickPick(
        (Object.keys(FOLLOW_LABELS) as FollowProto[]).map((p) => ({
          label: `${FOLLOW_LABELS[p]} Stream`,
          proto: p,
        })),
        { title: `Follow Stream (packet ${target})` },
      );
      chosen = pick?.proto;
    }
    if (chosen) {
      FollowPanel.show(context, session, chosen, target);
    }
  };
  context.subscriptions.push(
    vscode.commands.registerCommand("pcapViewer.followStream", (frame?: number) =>
      follow(undefined, frame),
    ),
    ...(Object.entries(FOLLOW_COMMANDS) as [FollowProto, string][]).map(([proto, command]) =>
      vscode.commands.registerCommand(command, (frame?: number) => follow(proto, frame)),
    ),
    // Args {key, seq, wrap, reorder} run the check with those fields at once.
    vscode.commands.registerCommand("pcapViewer.statistics.sequences", (args?: unknown) => {
      const session = requireSession(provider);
      return session
        ? StatsPanel.show(
            context,
            session,
            "sequences",
            args ? normalizeSequenceParams(args) : undefined,
          )
        : undefined;
    }),
    ...Object.entries(STATS_COMMANDS).map(([command, kind]) =>
      vscode.commands.registerCommand(command, () => {
        const session = requireSession(provider);
        return session ? StatsPanel.show(context, session, kind) : undefined;
      }),
    ),
    vscode.commands.registerCommand("pcapViewer.statistics.overview", () => {
      const session = requireSession(provider);
      return session ? OverviewPanel.show(context, session) : undefined;
    }),
    vscode.commands.registerCommand("pcapViewer.statistics.tcpStreamGraph", (frame?: number) => {
      const session = requireSession(provider);
      const target = typeof frame === "number" ? frame : session?.selectedFrame;
      if (!session) {
        return undefined;
      }
      if (target === null || target === undefined) {
        void vscode.window.showInformationMessage("Select a packet of the TCP stream first.");
        return undefined;
      }
      return TcpGraphPanel.show(context, session, target);
    }),
    // (Registered, not contributed: HTTP Requests' rows open it with their
    // packets; the smoke test calls it with one.)
    vscode.commands.registerCommand("pcapViewer.httpExchange", (args?: unknown) => {
      const session = requireSession(provider);
      const ask = httpExchangeAsk(args);
      if (!session) {
        return undefined;
      }
      if (!ask) {
        void vscode.window
          .showInformationMessage(
            "Pick a request in HTTP Requests (PCAP Statistics) to show it with its response.",
            "Open HTTP Requests",
          )
          .then((choice) =>
            choice
              ? vscode.commands.executeCommand("pcapViewer.statistics.httpRequests")
              : undefined,
          );
        return undefined;
      }
      return HttpPanel.show(context, session, ask);
    }),
    vscode.commands.registerCommand(
      "pcapViewer.comparePackets",
      async (args?: { frames?: unknown[] }) => {
        const session = requireSession(provider);
        if (!session) {
          return undefined;
        }
        const last = session.lastFrame;
        const valid = (n: unknown): n is number =>
          typeof n === "number" &&
          Number.isInteger(n) &&
          n >= 1 &&
          (last === undefined || n <= last);
        // Two packets given (the row menu) or selected; else ask for the second one.
        let frames = (Array.isArray(args?.frames) ? args.frames : []).filter(valid);
        if (!frames.length) {
          if (session.selectedFrames.length > 2) {
            void vscode.window.showInformationMessage(
              `Select two packets to compare (${session.selectedFrames.length} are selected).`,
            );
            return undefined;
          }
          frames = session.selectedFrames.length
            ? session.selectedFrames
            : session.selectedFrame !== null
              ? [session.selectedFrame]
              : [];
        }
        if (!frames.length) {
          void vscode.window.showInformationMessage("Select a packet to compare first.");
          return undefined;
        }
        if (frames.length === 1) {
          const first = frames[0];
          const other = await vscode.window.showInputBox({
            title: "Compare Packets",
            prompt: `Compare packet ${first} with packet number…`,
            placeHolder: "Packet number",
            validateInput: (text) => packetNumberProblem(text, last, first),
          });
          const second = other === undefined ? undefined : parsePacketNumber(other);
          if (second === undefined || second === first) {
            return undefined;
          }
          frames = [first, second];
        }
        return ComparePanel.show(context, session, [frames[0], frames[1]]);
      },
    ),
    vscode.commands.registerCommand("pcapViewer.showPacketInNewWindow", (frame?: number) => {
      const session = requireSession(provider);
      const target = typeof frame === "number" ? frame : session?.selectedFrame;
      if (!session) {
        return undefined;
      }
      if (target === null || target === undefined) {
        void vscode.window.showInformationMessage("Select a packet first.");
        return undefined;
      }
      return PacketPanel.show(context, session, { kind: "packet", frame: target });
    }),
    vscode.commands.registerCommand("pcapViewer.fileFormat", () => {
      const session = requireSession(provider);
      return session ? PacketPanel.show(context, session, { kind: "file" }) : undefined;
    }),
    vscode.commands.registerCommand("pcapViewer.statistics.flowGraph", () => {
      const session = requireSession(provider);
      return session ? FlowGraphPanel.show(context, session) : undefined;
    }),
    vscode.commands.registerCommand("pcapViewer.statistics.voipCalls", () => {
      const session = requireSession(provider);
      return session ? VoipPanel.show(context, session) : undefined;
    }),
    vscode.commands.registerCommand("pcapViewer.exportObjects", () => {
      const session = requireSession(provider);
      return session ? ObjectsPanel.show(context, session) : undefined;
    }),
    vscode.commands.registerCommand("pcapViewer.replay", () => {
      const session = requireSession(provider);
      return session ? ReplayPanel.show(context, session) : undefined;
    }),
  );
}
