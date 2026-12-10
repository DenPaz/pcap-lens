import * as path from "node:path";
import * as vscode from "vscode";
import {
  ExplainOutcome,
  ExplainSink,
  TriageOutcome,
  aiEnabled,
  describeToolCall,
  pseudonymizing,
  listModels,
  modelSetting,
} from "../ai";
import {
  AnomalyTarget,
  CallSummary,
  ExpertRow,
  anomalyQuery,
  defaultExpertQuestion,
  parseAnomalyArgs,
} from "../aiAnomaly";
import {
  AGENT_MODE,
  AgentAsk,
  AskRoute,
  PCAP_RETIREMENT_NOTE,
  agentQuery,
  askInSetting,
  askRoutes,
} from "../aiAgentQuery";
import { STATISTICS_CONSENT } from "../aiConsent";
import { CaptureDiff, compareQuery, parseCompareArgs } from "../aiCompare";
import { modelItems, modelLabel, unusableReason, unusableWhy } from "../aiModel";
import { AddressMasker, withStandInNote } from "../aiPrivacy";
import { EXPLAIN_LIMITS, PACKET_DATA_CONSENT, explainQuery, parseExplainArgs } from "../aiExplain";
import { formatNumber, summaryQuery } from "../aiSummary";
import { SEVERITY_LABELS, TriageCheck, sortFindings, triageQuery } from "../aiTriage";
import { findingsBlocks, markdown as reportMarkdown } from "../captureReport";
import {
  PCAP_TOOLS,
  TOOL_LIMITS,
  ToolBackend,
  ToolConsent,
  ToolHost,
  VIEWER_TOOLS,
  runTool,
} from "../aiTools";
import type { BackendClient } from "../backendClient";
import { SECTION } from "../config";
import { toolsRuntime } from "../lmTools";
import type { PcapEditorProvider, PcapEditorSession } from "../pcapEditor";
import { OtherCapture, captureProfile, pickOtherCapture, resolveCapturePath } from "./compare";
import {
  ToolCaptures,
  captureLabel,
  resolveToolCapture,
  letToolsRead,
  viewerOf,
} from "./toolCaptures";
import { requireSession } from "./filter";

/** "PCAP: Suggest Display Filter…": describe the packets, pick a validated filter, it lands in the filter bar. */
export async function suggestDisplayFilter(
  provider: PcapEditorProvider,
): Promise<string | undefined> {
  const session = requireSession(provider);
  if (!session) {
    return undefined;
  }
  if (!aiEnabled()) {
    void vscode.window.showInformationMessage("AI help is turned off (pcapViewer.ai.enabled).");
    return undefined;
  }
  const request = await vscode.window.showInputBox({
    title: "Suggest Display Filter",
    prompt:
      "Describe the packets you want to see. Only this text, the current filter and protocol/field names are sent to the language model.",
    placeHolder: "e.g. DNS queries for example.com that got no answer",
  });
  if (!request?.trim()) {
    return undefined;
  }
  const outcome = await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: "Asking the language model for display filters…",
      cancellable: true,
    },
    (_progress, token) => session.suggestFilters(request, token),
  );
  if (!outcome.suggestions.length) {
    if (outcome.message && outcome.message !== "Cancelled.") {
      void vscode.window.showInformationMessage(`PCAP Lens: ${outcome.message}`);
    }
    return undefined;
  }
  const pick = await vscode.window.showQuickPick(
    outcome.suggestions.map((s) => ({ label: s.filter, detail: s.explanation })),
    {
      title: "Suggested display filters (checked with tshark)",
      placeHolder: "Pick one to put it in the filter bar (Enter there applies it)",
      matchOnDetail: true,
    },
  );
  if (!pick) {
    return undefined;
  }
  session.reveal();
  session.prepareFilter(pick.label);
  return pick.label;
}

/**
 * "PCAP: Choose Language Model…": every chat model VS Code offers (Copilot's,
 * other extensions', local ones), saved in pcapViewer.ai.model (user
 * settings). `{id}` skips the picker ("" = automatic). Returns the setting.
 */
export async function chooseLanguageModel(args?: { id?: unknown }): Promise<string | undefined> {
  let id: string | undefined = typeof args?.id === "string" ? args.id : undefined;
  if (id === undefined) {
    const current = modelSetting();
    const items = modelItems(await listModels(), current).map((m) =>
      m.separator
        ? { label: m.label, kind: vscode.QuickPickItemKind.Separator, id: undefined }
        : { label: m.label, description: m.description, detail: m.detail, id: m.id },
    );
    const pick = await vscode.window.showQuickPick(items, {
      title: "Language Model for PCAP Lens",
      placeHolder:
        "The AI features use only this model; a model running on your machine keeps what they send there",
      matchOnDescription: true,
      matchOnDetail: true,
    });
    if (pick?.id === undefined) {
      return undefined;
    }
    id = pick.id;
    const problem = id ? await checkModel(id) : undefined;
    if (problem) {
      void vscode.window.showWarningMessage(problem);
      return undefined;
    }
  }
  await vscode.workspace
    .getConfiguration(SECTION)
    .update("ai.model", id, vscode.ConfigurationTarget.Global);
  return id;
}

/**
 * One short request to a model just picked: VS Code lists models it keeps
 * for its own chat, and entries that answer extensions with nothing, so a
 * pick is only saved once the model answered. Undefined when it did (or is
 * gone: the setting then says so); else why it wasn't chosen.
 */
async function checkModel(id: string): Promise<string | undefined> {
  const [model] = await vscode.lm.selectChatModels({ id }).then(
    (m) => m,
    () => [],
  );
  if (!model) {
    return undefined;
  }
  const label = modelLabel(model);
  return vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: `Checking ${label}…`,
      cancellable: true,
    },
    async (_progress, token) => {
      try {
        const response = await model.sendRequest(
          [vscode.LanguageModelChatMessage.User("Reply with the single word OK.")],
          { justification: "PCAP Lens checks that the model you picked answers it." },
          token,
        );
        let text = "";
        for await (const part of response.text) {
          text += part;
        }
        const reason = unusableReason(undefined, text);
        return reason ? `${unusableWhy(label, reason)}, so it wasn't chosen.` : undefined;
      } catch (err) {
        if (token.isCancellationRequested) {
          return `The check of ${label} was cancelled, so it wasn't chosen.`;
        }
        const reason = unusableReason(err);
        return reason
          ? `${unusableWhy(label, reason)}, so it wasn't chosen.`
          : `${label} didn't answer (${(err as Error)?.message ?? err}), so it wasn't chosen.`;
      }
    },
  );
}

// ---------------------------------------------------------------------- explaining packets

function aiSetting(
  key: "allowPacketData" | "allowPacketBytes" | "allowCaptureStatistics",
): boolean {
  // Application-scoped: a workspace can't turn these on for the user.
  return vscode.workspace.getConfiguration(SECTION).get<boolean>(`ai.${key}`, false);
}

/** The user's consent to send packet data: the setting, else a one-time modal prompt that saves it. */
export async function packetDataConsent(): Promise<{ allowed: boolean; includeBytes: boolean }> {
  if (!aiSetting("allowPacketData")) {
    const allow = "Allow";
    const choice = await vscode.window.showWarningMessage(
      "Send packet data to the language model?",
      { modal: true, detail: PACKET_DATA_CONSENT },
      allow,
    );
    if (choice !== allow) {
      return { allowed: false, includeBytes: false };
    }
    await vscode.workspace
      .getConfiguration(SECTION)
      .update("ai.allowPacketData", true, vscode.ConfigurationTarget.Global);
  }
  return { allowed: true, includeBytes: aiSetting("allowPacketBytes") };
}

/** What the tools may return, from the settings (allowing packet data implies statistics). */
export function toolConsent(): ToolConsent {
  const packetData = aiSetting("allowPacketData");
  return { statistics: packetData || aiSetting("allowCaptureStatistics"), packetData };
}

/**
 * The user's consent to send statistics computed from the capture (summary,
 * anomalies, tools): the setting (or allowPacketData), else a one-time modal
 * prompt that saves it.
 */
export async function statisticsConsent(): Promise<boolean> {
  if (toolConsent().statistics) {
    return true;
  }
  const allow = "Allow";
  const choice = await vscode.window.showWarningMessage(
    "Send statistics computed from the capture to the language model?",
    { modal: true, detail: STATISTICS_CONSENT },
    allow,
  );
  if (choice !== allow) {
    return false;
  }
  await vscode.workspace
    .getConfiguration(SECTION)
    .update("ai.allowCaptureStatistics", true, vscode.ConfigurationTarget.Global);
  return true;
}

function statisticsRefused(stream: vscode.ChatResponseStream, what: string): void {
  stream.markdown(
    `${what} sends statistics computed from the capture (addresses, host names, counts) to the language model, so it needs your permission first.`,
  );
  stream.button({
    command: "workbench.action.openSettings",
    title: "Open Setting",
    arguments: [`${SECTION}.ai.allowCaptureStatistics`],
  });
}

/** The frames to explain: those named, else the packets selected in the list. */
function framesToExplain(session: PcapEditorSession, named: number[]): number[] {
  if (named.length) {
    return named;
  }
  if (session.selectedFrames.length) {
    return [...session.selectedFrames].sort((a, b) => a - b);
  }
  return session.selectedFrame !== null ? [session.selectedFrame] : [];
}

const shorten = (s: string, max = 40) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** `@pcap /explain <frames> [question]`: stream the explanation with Go to packet / Apply filter buttons. */
async function explainInChat(
  provider: PcapEditorProvider,
  prompt: string,
  stream: vscode.ChatResponseStream,
  token: vscode.CancellationToken,
): Promise<void> {
  const session = provider.activeSession;
  if (!session?.openInfo) {
    stream.markdown(
      "Open a capture in PCAP Lens first, then ask about packets, e.g. *@pcap /explain 12*.",
    );
    return;
  }
  const args = parseExplainArgs(prompt);
  const frames = framesToExplain(session, args.frames);
  if (!frames.length) {
    stream.markdown(
      "Which packets? Name them (*@pcap /explain 12 15-17*) or select them in the packet list first.",
    );
    return;
  }
  const consent = await packetDataConsent();
  if (!consent.allowed) {
    stream.markdown(
      "Explaining packets sends their contents to the language model, so it needs your permission first.",
    );
    stream.button({
      command: "workbench.action.openSettings",
      title: "Open Setting",
      arguments: [`${SECTION}.ai.allowPacketData`],
    });
    return;
  }
  const sink: ExplainSink = {
    progress: (m) => stream.progress(m),
    markdown: (t) => stream.markdown(t),
  };
  const outcome = await session.explainPackets(
    frames,
    args.question,
    consent.includeBytes,
    sink,
    token,
  );
  explainButtons(outcome, (command, title, arg) =>
    stream.button({ command, title, arguments: [arg] }),
  );
  if (outcome.message && outcome.message !== "Cancelled.") {
    stream.markdown(`\n\n*${outcome.message}*`);
  }
}

function explainButtons(
  outcome: ExplainOutcome,
  add: (command: string, title: string, arg: number | string) => void,
): void {
  for (const frame of outcome.frames) {
    add("pcapViewer.goToPacket", `Go to packet ${frame}`, frame);
  }
  for (const filter of outcome.filters) {
    add("pcapViewer.applyFilter", `Apply filter: ${shorten(filter)}`, filter);
  }
}

/** An outcome's buttons (and note) at the end of a chat answer. */
function finishInChat(stream: vscode.ChatResponseStream, outcome: ExplainOutcome): void {
  explainButtons(outcome, (command, title, arg) =>
    stream.button({ command, title, arguments: [arg] }),
  );
  for (const need of outcome.refused ?? []) {
    const setting = need === "packetData" ? "allowPacketData" : "allowCaptureStatistics";
    stream.button({
      command: "workbench.action.openSettings",
      title: `Allow: ${setting}`,
      arguments: [`${SECTION}.ai.${setting}`],
    });
  }
  if (outcome.message && outcome.message !== "Cancelled.") {
    stream.markdown(`\n\n*${outcome.message}*`);
  }
}

const chatSink = (stream: vscode.ChatResponseStream): ExplainSink => ({
  progress: (m) => stream.progress(m),
  markdown: (t) => stream.markdown(t),
});

/** `@pcap /summary [question]`: a summary of the capture from its statistics. */
async function summaryInChat(
  provider: PcapEditorProvider,
  prompt: string,
  stream: vscode.ChatResponseStream,
  token: vscode.CancellationToken,
): Promise<void> {
  const session = provider.activeSession;
  if (!session?.openInfo) {
    stream.markdown(
      "Open a capture in PCAP Lens first, then ask for a summary with *@pcap /summary*.",
    );
    return;
  }
  if (!(await statisticsConsent())) {
    statisticsRefused(stream, "Summarizing a capture");
    return;
  }
  finishInChat(stream, await session.summarize(prompt.trim(), chatSink(stream), token));
}

const SEVERITY_ICONS = { high: "error", medium: "warning", low: "info", info: "circle-outline" };

/** What tshark counted for a finding's check ("tshark counted 1,234 packets"). */
function checkNote(checks: readonly TriageCheck[] | undefined, id: string | undefined): string {
  const check = id ? checks?.find((c) => c.id === id) : undefined;
  return check?.count !== undefined
    ? `tshark counted ${formatNumber(check.count)} packet${check.count === 1 ? "" : "s"} (${check.title}).`
    : "";
}

/** `@pcap /triage [focus]`: ranked findings, each with Apply filter and Go to packet buttons. */
async function triageInChat(
  provider: PcapEditorProvider,
  prompt: string,
  stream: vscode.ChatResponseStream,
  token: vscode.CancellationToken,
): Promise<void> {
  const session = provider.activeSession;
  if (!session?.openInfo) {
    stream.markdown("Open a capture in PCAP Lens first, then triage it with *@pcap /triage*.");
    return;
  }
  if (!(await statisticsConsent())) {
    statisticsRefused(stream, "Triaging a capture");
    return;
  }
  const outcome = await session.triage(prompt.trim(), chatSink(stream), token);
  const report = outcome.report;
  if (!report) {
    finishInChat(stream, { ...outcome, frames: [], filters: [] });
    return;
  }
  const md = (build: (m: vscode.MarkdownString) => void) => {
    const m = new vscode.MarkdownString(undefined, true);
    build(m);
    stream.markdown(m);
  };
  // (The scans tshark found, above whatever the model made of them; escaped by scanNote.)
  if (outcome.scans?.markdown) {
    stream.markdown(outcome.scans.markdown);
    for (const filter of outcome.scans.filters) {
      stream.button({
        command: "pcapViewer.applyFilter",
        title: `Apply filter: ${shorten(filter)}`,
        arguments: [filter],
      });
    }
  }
  if (report.summary) {
    md((m) => m.appendText(report.summary).appendMarkdown("\n\n"));
  }
  if (!report.findings.length) {
    md((m) => m.appendText("No findings."));
  }
  for (const f of sortFindings(report.findings)) {
    md((m) => {
      m.appendMarkdown(`$(${SEVERITY_ICONS[f.severity]}) **${SEVERITY_LABELS[f.severity]}**: `)
        .appendText(f.title)
        .appendMarkdown("\n\n")
        .appendText(f.detail);
      const note = checkNote(outcome.checks, f.check);
      if (note) {
        m.appendMarkdown("\n\n*").appendText(note).appendMarkdown("*");
      }
      m.appendMarkdown("\n\n");
    });
    if (f.filter) {
      stream.button({
        command: "pcapViewer.applyFilter",
        title: `Apply filter: ${shorten(f.filter)}`,
        arguments: [f.filter],
      });
    }
    for (const frame of f.frames.slice(0, 3)) {
      stream.button({
        command: "pcapViewer.goToPacket",
        title: `Go to packet ${frame}`,
        arguments: [frame],
      });
    }
  }
  md((m) =>
    m.appendMarkdown(
      `\n*Written by ${outcome.model ?? "the language model"} from tshark's counts: check the findings against the packets.*`,
    ),
  );
}

/** A triage as Markdown, for the editor fallback. */
function triageMarkdown(outcome: TriageOutcome): string {
  if (!outcome.report) {
    return "";
  }
  // (Without the "Findings" heading: the document has its own.)
  const scans = outcome.scans?.markdown ? `\n${outcome.scans.markdown}` : "";
  return (
    scans +
    reportMarkdown(
      findingsBlocks(outcome.report, outcome.model ?? "language model").slice(1),
    ).replace(/^/, "\n")
  );
}

/**
 * Compare the open capture with `other`: the other's profile (its editor's,
 * else a short-lived backend's), then the session's diff and answer.
 */
async function runCompare(
  provider: PcapEditorProvider,
  context: vscode.ExtensionContext,
  log: vscode.LogOutputChannel,
  session: PcapEditorSession,
  other: OtherCapture,
  question: string,
  sink: ExplainSink,
  token: vscode.CancellationToken,
): Promise<ExplainOutcome> {
  const name = path.basename(other.uri.fsPath);
  const started = Date.now();
  const elapsed = () => `${((Date.now() - started) / 1000).toFixed(1)} s`;
  log.info(`compare: ${path.basename(session.uri.fsPath)} with ${other.uri.fsPath} (${other.is})`);
  try {
    sink.progress(`Computing ${name}'s statistics with tshark…`);
    const profile = await captureProfile(provider, context, log, other.uri, token);
    log.info(`compare: ${name}'s profile after ${elapsed()}`);
    const outcome = await session.compare({ profile, name, is: other.is }, question, sink, token);
    log.info(`compare: done after ${elapsed()}${outcome.message ? `: ${outcome.message}` : ""}`);
    return outcome;
  } catch (err) {
    const message = token.isCancellationRequested
      ? "Cancelled."
      : `Couldn't compare with ${name}: ${(err as Error)?.message ?? err}`;
    log.warn(`compare: ${message} (after ${elapsed()})`);
    return { frames: [], filters: [], message };
  }
}

/**
 * `@pcap /compare <capture | #ref> [question]`: what changed between the open
 * capture and another. A capture named in chat is the baseline; `#ref` is a
 * comparison set up by the command (which asks for the baseline).
 */
async function compareInChat(
  provider: PcapEditorProvider,
  context: vscode.ExtensionContext,
  log: vscode.LogOutputChannel,
  prompt: string,
  stream: vscode.ChatResponseStream,
  token: vscode.CancellationToken,
): Promise<void> {
  const session = provider.activeSession;
  if (!session?.openInfo) {
    stream.markdown(
      "Open a capture in PCAP Lens first, then compare it with a baseline, e.g. *@pcap /compare baseline.pcapng*.",
    );
    return;
  }
  const args = parseCompareArgs(prompt);
  let other: OtherCapture | undefined;
  if (args.ref !== undefined) {
    other = compareSelections.get(args.ref);
    if (!other) {
      stream.markdown("That comparison is no longer available. Start it again:");
    }
  } else if (args.path) {
    const uri = resolveCapturePath(args.path, session);
    if (!uri) {
      stream.markdown(
        new vscode.MarkdownString().appendText(
          `There is no file ${args.path} next to the open capture or in the workspace.`,
        ),
      );
    } else if (uri.fsPath === session.uri.fsPath) {
      stream.markdown("Name another capture than the open one.");
    } else {
      other = { uri, is: "before" };
    }
  } else {
    stream.markdown(
      "Which capture should I compare with? Name the baseline (*@pcap /compare baseline.pcapng*) or pick it:",
    );
  }
  if (!other) {
    stream.button({ command: "pcapViewer.compareCaptures", title: "Compare Captures…" });
    return;
  }
  if (!(await statisticsConsent())) {
    statisticsRefused(stream, "Comparing captures");
    return;
  }
  finishInChat(
    stream,
    await runCompare(
      provider,
      context,
      log,
      session,
      other,
      args.question,
      chatSink(stream),
      token,
    ),
  );
}

/** Expert rows sent by the Expert Information panel, by reference (`@pcap /anomaly expert #N`). */
const expertSelections = new Map<number, ExpertRow[]>();
let nextSelection = 1;
const MAX_SELECTIONS = 20;

/** Calls sent by the VoIP Calls panel, by reference (`@pcap /anomaly call #N`). */
const callSelections = new Map<number, CallSummary>();

/** Keep `value` under a new reference in `map`, dropping the oldest beyond MAX_SELECTIONS. */
function keep<T>(map: Map<number, T>, value: T): number {
  const ref = nextSelection++;
  map.set(ref, value);
  for (const old of map.keys()) {
    if (map.size <= MAX_SELECTIONS) {
      break;
    }
    map.delete(old);
  }
  return ref;
}

/** Comparisons started by _Compare Captures with AI…_, by reference (`@pcap /compare #N`). */
const compareSelections = new Map<number, OtherCapture>();

function keepSelection(rows: ExpertRow[]): number {
  return keep(expertSelections, rows);
}

/** `@pcap /anomaly stream N | call #ref | expert [#ref] [question]`: explain expert information, a TCP stream or a VoIP call. */
async function anomalyInChat(
  provider: PcapEditorProvider,
  prompt: string,
  stream: vscode.ChatResponseStream,
  token: vscode.CancellationToken,
): Promise<void> {
  const session = provider.activeSession;
  if (!session?.openInfo) {
    stream.markdown(
      "Open a capture in PCAP Lens first, then ask about its expert information (*@pcap /anomaly*) or a TCP stream (*@pcap /anomaly stream 3*).",
    );
    return;
  }
  const { target, question } = parseAnomalyArgs(prompt);
  let rows: ExpertRow[] | undefined;
  const call = target.kind === "call" ? callSelections.get(target.ref) : undefined;
  if (target.kind === "expert" && target.ref !== undefined) {
    rows = expertSelections.get(target.ref);
    if (!rows) {
      stream.markdown(
        "*That selection is no longer available: explaining the capture's errors and warnings instead.*\n\n",
      );
    }
  }
  if (!(await statisticsConsent())) {
    statisticsRefused(stream, "Explaining expert information, a TCP stream or a call");
    return;
  }
  finishInChat(
    stream,
    await session.explainAnomaly({ target, rows, call, question }, chatSink(stream), token),
  );
}

/** A chat request a button made: its query, and the agent (`mode`) it asked. */
export interface ChatRequest {
  readonly query: string;
  readonly mode?: string;
}

/**
 * The last chat requests the buttons made, newest last, for the smoke test
 * only: kept while the extension runs under tests (`ExtensionMode.Test`),
 * since a query can hold the user's question and the extension's API is
 * open to every other extension (Codex review of the 0.37.0 PR).
 */
export const chatRequests: ChatRequest[] = [];
const CHAT_REQUESTS_KEPT = 20;
let recordingRequests = false;

function recordChatRequest(request: ChatRequest): void {
  if (!recordingRequests) {
    return;
  }
  chatRequests.push(request);
  chatRequests.splice(0, Math.max(0, chatRequests.length - CHAT_REQUESTS_KEPT));
}

/** Open the chat view with `query` sent. False when VS Code can't (no chat, or the command refuses). */
async function openChatWith(query: string, log: vscode.LogOutputChannel): Promise<boolean> {
  if (typeof vscode.chat?.createChatParticipant !== "function") {
    return false; // no @pcap participant to answer
  }
  if (!(await vscode.commands.getCommands(true)).includes("workbench.action.chat.open")) {
    return false;
  }
  recordChatRequest({ query });
  try {
    await vscode.commands.executeCommand("workbench.action.chat.open", { query });
    return true;
  } catch (err) {
    log.info(
      `workbench.action.chat.open failed (${(err as Error)?.message ?? err}); asking the language model directly`,
    );
    return false;
  }
}

/**
 * Where a viewer AI command asks first (`askRoutes`: the PCAP Lens agent, or
 * `@pcap` when chosen or without the tools API; the editor is always last).
 * `agentCan` false: the agent's tools can't take this request.
 */
function askRoute(agentCan = true): AskRoute {
  return askRoutes({
    setting: askInSetting(vscode.workspace.getConfiguration(SECTION).get("ai.askIn")),
    tools: toolsRuntime() !== undefined,
    agentCan,
  })[0];
}

/**
 * Open the chat view in the PCAP Lens agent with `ask`'s request sent (an
 * agent VS Code doesn't know is ignored: the request goes to the current
 * one). False when VS Code can't, and the editor answers instead.
 */
async function openAgentWith(ask: AgentAsk, log: vscode.LogOutputChannel): Promise<boolean> {
  if (!(await vscode.commands.getCommands(true)).includes("workbench.action.chat.open")) {
    return false;
  }
  const query = agentQuery(ask);
  recordChatRequest({ query, mode: AGENT_MODE });
  try {
    await vscode.commands.executeCommand("workbench.action.chat.open", { query, mode: AGENT_MODE });
    return true;
  } catch (err) {
    log.info(
      `workbench.action.chat.open in the ${AGENT_MODE} agent failed (${(err as Error)?.message ?? err}); answering in an editor`,
    );
    return false;
  }
}

/**
 * Without the chat view: ask the language model directly and stream the answer
 * into an untitled Markdown document, then offer the same buttons.
 */
async function explainInEditor(session: PcapEditorSession, frames: number[]): Promise<void> {
  const consent = await packetDataConsent();
  if (!consent.allowed) {
    return;
  }
  await answerInEditor(
    `Packets ${frames.slice(0, EXPLAIN_LIMITS.maxPackets).join(", ")}`,
    "Explaining packets…",
    (sink, token) => session.explainPackets(frames, "", consent.includeBytes, sink, token),
  );
}

/** Stream an answer into a new untitled Markdown editor beside the capture, then offer its buttons. */
async function answerInEditor(
  heading: string,
  progressTitle: string,
  run: (sink: ExplainSink, token: vscode.CancellationToken) => Promise<ExplainOutcome>,
): Promise<void> {
  const doc = await vscode.workspace.openTextDocument({
    language: "markdown",
    content: `# ${heading}\n\n`,
  });
  const editor = await vscode.window.showTextDocument(doc, {
    viewColumn: vscode.ViewColumn.Beside,
    preview: false,
  });
  let pending = "";
  let writing = Promise.resolve();
  const flush = () => {
    const text = pending;
    pending = "";
    writing = writing.then(async () => {
      if (text) {
        await editor.edit((e) => e.insert(doc.lineAt(doc.lineCount - 1).range.end, text));
      }
    });
    return writing;
  };
  const outcome = await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: progressTitle,
      cancellable: true,
    },
    async (progress, token) => {
      const timer = setInterval(() => void flush(), 150);
      try {
        const sink: ExplainSink = {
          progress: (m) => progress.report({ message: m }),
          markdown: (t) => (pending += t),
        };
        return await run(sink, token);
      } finally {
        clearInterval(timer);
        await flush();
      }
    },
  );
  if (!outcome.frames.length && !outcome.filters.length) {
    if (outcome.message && outcome.message !== "Cancelled.") {
      void vscode.window.showInformationMessage(`PCAP Lens: ${outcome.message}`);
    }
    return;
  }
  const actions: { title: string; run: () => void }[] = [];
  explainButtons(outcome, (command, title, arg) =>
    actions.push({ title, run: () => void vscode.commands.executeCommand(command, arg) }),
  );
  const shown = actions.slice(0, 3); // a notification shows a few buttons
  const pick = await vscode.window.showInformationMessage(
    outcome.message ?? "Explanation ready.",
    ...shown.map((a) => a.title),
  );
  shown.find((a) => a.title === pick)?.run();
}

/** "PCAP: Summarize Capture with Copilot": the agent (or @pcap /summary), else a direct request. */
export async function summarizeCapture(
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
): Promise<void> {
  const session = requireSession(provider);
  if (!session) {
    return;
  }
  if (!aiEnabled()) {
    void vscode.window.showInformationMessage("AI help is turned off (pcapViewer.ai.enabled).");
    return;
  }
  const route = askRoute();
  if (route === "agent") {
    if (!(await statisticsConsent())) {
      return;
    }
    if (await openAgentWith({ kind: "summary", capture: captureLabel(session.uri) }, log)) {
      return;
    }
  } else if (route === "pcap" && (await openChatWith(summaryQuery(), log))) {
    return;
  }
  if (await statisticsConsent()) {
    await answerInEditor(
      `Summary of ${path.basename(session.uri.fsPath)}`,
      "Summarizing the capture…",
      (sink, token) => session.summarize("", sink, token),
    );
  }
}

/**
 * "PCAP: Compare Captures with AI…": pick the other capture and the baseline,
 * then ask the agent (or @pcap /compare #N), else an editor. `{other, baseline}`
 * (a path, and "other" or "open" as in the tool) skip the questions.
 */
export async function compareCaptures(
  context: vscode.ExtensionContext,
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
  args?: unknown,
): Promise<void> {
  const session = requireSession(provider);
  if (!session) {
    return;
  }
  if (!aiEnabled()) {
    void vscode.window.showInformationMessage("AI help is turned off (pcapViewer.ai.enabled).");
    return;
  }
  const given = args as { other?: unknown; baseline?: unknown } | undefined;
  const other: OtherCapture | undefined =
    typeof given?.other === "string" && given.other
      ? { uri: vscode.Uri.file(given.other), is: given.baseline === "open" ? "after" : "before" }
      : await pickOtherCapture(session);
  if (!other) {
    return;
  }
  if (other.uri.fsPath === session.uri.fsPath) {
    // (pickOtherCapture says so itself; arguments skip it)
    void vscode.window.showInformationMessage("Pick another capture to compare with.");
    return;
  }
  // (the user picked the other capture for this: the agent's tools may read it
  // wherever it is, as @pcap could; one not on disk goes to the editor)
  const route = askRoute(other.uri.scheme === "file");
  if (route === "agent") {
    if (!(await statisticsConsent())) {
      return;
    }
    const ask: AgentAsk = {
      kind: "compare",
      capture: captureLabel(session.uri),
      // (by its picked name: its file name alone could name another file
      // beside the open capture, which the tools look in first)
      other: letToolsRead(other.uri),
      baseline: other.is === "before" ? "other" : "open",
    };
    if (await openAgentWith(ask, log)) {
      return;
    }
  } else if (
    route === "pcap" &&
    (await openChatWith(compareQuery(keep(compareSelections, other)), log))
  ) {
    return;
  }
  if (await statisticsConsent()) {
    const [a, b] = [path.basename(other.uri.fsPath), path.basename(session.uri.fsPath)];
    await answerInEditor(
      other.is === "before" ? `Changes from ${a} to ${b}` : `Changes from ${b} to ${a}`,
      "Comparing the captures…",
      (sink, token) => runCompare(provider, context, log, session, other, "", sink, token),
    );
  }
}

/** "PCAP: Triage Capture with AI": the agent (or @pcap /triage), else findings in a Markdown editor. */
export async function triageCapture(
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
): Promise<void> {
  const session = requireSession(provider);
  if (!session) {
    return;
  }
  if (!aiEnabled()) {
    void vscode.window.showInformationMessage("AI help is turned off (pcapViewer.ai.enabled).");
    return;
  }
  const route = askRoute();
  if (route === "agent") {
    if (!(await statisticsConsent())) {
      return;
    }
    if (await openAgentWith({ kind: "triage", capture: captureLabel(session.uri) }, log)) {
      return;
    }
  } else if (route === "pcap" && (await openChatWith(triageQuery(), log))) {
    return;
  }
  if (await statisticsConsent()) {
    await answerInEditor(
      `Triage of ${path.basename(session.uri.fsPath)}`,
      "Triaging the capture…",
      async (sink, token) => {
        const outcome = await session.triage("", sink, token);
        sink.markdown(triageMarkdown(outcome));
        return outcome;
      },
    );
  }
}

/** What the Expert Information, TCP Stream Graph and VoIP Calls panels ask about (their "Ask Copilot…" buttons). */
export type AnomalyAsk =
  | { kind: "expert"; rows: ExpertRow[]; question?: string; sessionId?: number }
  | { kind: "stream"; stream: number; question?: string; sessionId?: number }
  | {
      kind: "call";
      call: CallSummary;
      /** Its number in voip_calls' list (what the agent's tools take), and whether RTP was found heuristically. */
      callId?: number;
      heuristic?: boolean;
      question?: string;
      sessionId?: number;
    };

/** "Ask Copilot…" from a panel: the agent (or @pcap /anomaly), else a direct request. */
export async function askAboutAnomaly(
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
  ask: AnomalyAsk,
): Promise<void> {
  const session =
    provider.allSessions.find((s) => s.id === ask.sessionId) ?? requireSession(provider);
  if (!session) {
    return;
  }
  if (!aiEnabled()) {
    void vscode.window.showInformationMessage("AI help is turned off (pcapViewer.ai.enabled).");
    return;
  }
  session.activate(); // @pcap answers about the active capture
  let target: AnomalyTarget;
  let rows: ExpertRow[] | undefined;
  let call: CallSummary | undefined;
  let question = ask.question ?? "";
  if (ask.kind === "call") {
    call = ask.call;
    target = { kind: "call", ref: keep(callSelections, call) };
    question ||= "Explain this call: did it work, and how was its audio?";
  } else if (ask.kind === "stream") {
    target = { kind: "stream", stream: ask.stream };
    question ||= "Explain this stream: is anything wrong, and why?";
  } else {
    rows = ask.rows.length ? ask.rows : undefined;
    target = { kind: "expert", ref: rows ? keepSelection(rows) : undefined };
    question ||= rows ? defaultExpertQuestion(rows) : "";
  }
  // (a call without its voip_calls number, which the tools take, goes to the editor)
  const route = askRoute(ask.kind !== "call" || ask.callId !== undefined);
  if (route === "agent") {
    if (!(await statisticsConsent())) {
      return;
    }
    const capture = captureLabel(session.uri);
    const agentAsk: AgentAsk =
      ask.kind === "stream"
        ? { kind: "stream", capture, stream: ask.stream, question: ask.question }
        : ask.kind === "call"
          ? {
              kind: "call",
              capture,
              call: ask.callId ?? 0,
              heuristic: ask.heuristic,
              question: ask.question,
            }
          : // (not `question`: defaultExpertQuestion quotes the row's message, packet text)
            { kind: "expert", capture, rows: ask.rows, question: ask.question };
    if (await openAgentWith(agentAsk, log)) {
      return;
    }
  } else if (route === "pcap" && (await openChatWith(anomalyQuery(target, question), log))) {
    return;
  }
  if (await statisticsConsent()) {
    const heading =
      ask.kind === "stream"
        ? `TCP stream ${ask.stream}`
        : ask.kind === "call"
          ? `Call from ${ask.call.from} to ${ask.call.to}`
          : "Expert information";
    await answerInEditor(heading, "Asking the language model…", (sink, token) =>
      session.explainAnomaly({ target, rows, call, question }, sink, token),
    );
  }
}

/** "Ask Copilot About This Packet…": the agent (or @pcap /explain), else a direct request. */
export async function askAboutPackets(
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
  frames?: unknown,
): Promise<void> {
  const session = requireSession(provider);
  if (!session) {
    return;
  }
  if (!aiEnabled()) {
    void vscode.window.showInformationMessage("AI help is turned off (pcapViewer.ai.enabled).");
    return;
  }
  const named = Array.isArray(frames)
    ? frames.filter((n): n is number => Number.isInteger(n) && n >= 1)
    : [];
  const picked = framesToExplain(session, named);
  if (!picked.length) {
    void vscode.window.showInformationMessage("Select the packets to ask about first.");
    return;
  }
  const route = askRoute();
  if (route === "agent") {
    if (!(await packetDataConsent()).allowed) {
      return;
    }
    const ask: AgentAsk = { kind: "packets", capture: captureLabel(session.uri), frames: picked };
    if (await openAgentWith(ask, log)) {
      return;
    }
  } else if (route === "pcap" && (await openChatWith(explainQuery(picked), log))) {
    return;
  }
  await explainInEditor(session, picked);
}

// ---------------------------------------------------------------------- chat participant

/**
 * "@pcap <request>" in the chat view: validated display filters for the active
 * capture, each with a button that applies it. "@pcap /explain <frames>" explains
 * packets (with consent: it sends packet data). Skipped if the chat API isn't there.
 */
function registerChatParticipant(
  context: vscode.ExtensionContext,
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
  captures: ToolCaptures,
): void {
  if (typeof vscode.chat?.createChatParticipant !== "function") {
    log.info("chat API not available: @pcap chat participant not registered");
    return;
  }
  let retirementNoted = false;
  const participant = vscode.chat.createChatParticipant(
    "pcapViewer.pcap",
    async (request, _context, stream, token) => {
      if (!retirementNoted && toolsRuntime() !== undefined) {
        retirementNoted = true; // (once a window: where the agent can take over)
        stream.markdown(`${PCAP_RETIREMENT_NOTE}\n\n`);
      }
      if (request.command === "explain") {
        await explainInChat(provider, request.prompt, stream, token);
        return;
      }
      if (request.command === "triage") {
        await triageInChat(provider, request.prompt, stream, token);
        return;
      }
      if (request.command === "summary") {
        await summaryInChat(provider, request.prompt, stream, token);
        return;
      }
      if (request.command === "compare") {
        await compareInChat(provider, context, log, request.prompt, stream, token);
        return;
      }
      if (request.command === "anomaly") {
        await anomalyInChat(provider, request.prompt, stream, token);
        return;
      }
      const session = provider.activeSession;
      if (!session?.openInfo) {
        stream.markdown(
          "Open a capture in PCAP Lens first, then ask me for a display filter, e.g. *@pcap DNS queries that got no answer*.",
        );
        return;
      }
      if (!request.prompt.trim()) {
        stream.markdown(
          "Describe the packets you want to see, e.g. *@pcap TCP retransmissions to port 443*.",
        );
        return;
      }
      // With language model tools: answer from computed results (counts, statistics).
      if (session.toolsAvailable && (await statisticsConsent())) {
        const leases: Lease[] = [];
        try {
          finishInChat(
            stream,
            await session.answerWithTools(
              request.prompt,
              toolConsent(),
              chatSink(stream),
              token,
              toolHost(
                provider,
                context,
                log,
                captures,
                { uri: session.uri, backend: session.backend, session },
                token,
                leases,
              ),
            ),
          );
        } finally {
          release(leases);
        }
        return;
      }
      stream.progress("Asking for display filters and checking them with tshark…");
      const outcome = await session.suggestFilters(request.prompt, token);
      if (!outcome.suggestions.length) {
        stream.markdown(outcome.message ?? "I couldn't find a valid display filter for that.");
        return;
      }
      stream.markdown(
        new vscode.MarkdownString().appendText(
          `Display filters for ${path.basename(session.uri.fsPath)} (each checked with tshark):`,
        ),
      );
      for (const s of outcome.suggestions) {
        stream.markdown(
          new vscode.MarkdownString().appendCodeblock(s.filter, "").appendText(s.explanation),
        );
        stream.button({
          command: "pcapViewer.applyFilter",
          title: `Apply: ${s.filter.length > 40 ? `${s.filter.slice(0, 39)}…` : s.filter}`,
          arguments: [s.filter],
        });
      }
    },
  );
  participant.iconPath = new vscode.ThemeIcon("filter");
  context.subscriptions.push(participant);
}

export function registerAiCommands(
  context: vscode.ExtensionContext,
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
): void {
  recordingRequests = context.extensionMode === vscode.ExtensionMode.Test;
  context.subscriptions.push(
    vscode.commands.registerCommand("pcapViewer.suggestFilter", () =>
      suggestDisplayFilter(provider),
    ),
    vscode.commands.registerCommand("pcapViewer.chooseLanguageModel", (args?: { id?: unknown }) =>
      chooseLanguageModel(args),
    ),
    vscode.commands.registerCommand("pcapViewer.askAboutPackets", (frames?: unknown) =>
      askAboutPackets(provider, log, frames),
    ),
  );
  context.subscriptions.push(
    vscode.commands.registerCommand("pcapViewer.triageCapture", () => triageCapture(provider, log)),
    vscode.commands.registerCommand("pcapViewer.compareCaptures", (args?: unknown) =>
      compareCaptures(context, provider, log, args),
    ),
    vscode.commands.registerCommand("pcapViewer.summarizeCapture", () =>
      summarizeCapture(provider, log),
    ),
    vscode.commands.registerCommand("pcapViewer.askAboutAnomaly", (ask?: AnomalyAsk) =>
      ask
        ? askAboutAnomaly(provider, log, ask)
        : askAboutAnomaly(provider, log, { kind: "expert", rows: [] }),
    ),
  );
  // Captures the tools read that aren't open in the viewer (a `capture` argument).
  const captures = new ToolCaptures(context, log);
  context.subscriptions.push(captures);
  registerChatParticipant(context, provider, log, captures);
  registerLanguageModelTools(context, provider, log, captures);
}

/** The capture a tool reads: a viewer's (with its session), or one of the tools' own backends. */
interface ToolTarget {
  uri: vscode.Uri;
  backend?: BackendClient;
  session?: PcapEditorSession;
}

/** A backend that answers every request with why there is none (no capture open, none named). */
const NO_BACKEND: ToolBackend = {
  request: () => Promise.reject(new Error("No capture is open in PCAP Lens.")),
};

/** Gives back a backend of `ToolCaptures` a tool call was using. */
type Lease = () => void;

/** Gives back every backend a tool call took (`leases`), once it is done. */
function release(leases: Lease[]): void {
  for (const done of leases.splice(0)) {
    done();
  }
}

/** A tool input's `capture` argument ("" when there is none). */
function captureArg(input: unknown): string {
  const capture = (input as { capture?: unknown } | undefined)?.capture;
  return typeof capture === "string" ? capture.trim() : "";
}

/**
 * The capture a `capture` argument names: its viewer when open, else a
 * backend of the tools' own, kept open until the call gives it back (its
 * lease goes into `leases`).
 */
async function toolTarget(
  provider: PcapEditorProvider,
  context: vscode.ExtensionContext,
  captures: ToolCaptures,
  capture: string,
  leases: Lease[],
): Promise<ToolTarget | string> {
  const uri = await resolveToolCapture(capture, provider, context);
  if (typeof uri === "string") {
    return uri;
  }
  const session = viewerOf(provider, uri);
  if (session) {
    return { uri, backend: session.backend, session };
  }
  try {
    const { client, release: done } = await captures.acquire(uri);
    leases.push(done);
    return { uri, backend: client };
  } catch (err) {
    return `Couldn't read ${path.basename(uri.fsPath)}: ${(err as Error)?.message ?? err}`;
  }
}

/**
 * What the tools need from VS Code (aiTools.ts' ToolHost) for `target`: the
 * viewer's packet_detail parameters, a comparison with another capture file
 * (its profile from its editor or a short-lived backend, as the compare
 * command), and the capture a `capture` argument names.
 */
function toolHost(
  provider: PcapEditorProvider,
  context: vscode.ExtensionContext,
  log: vscode.LogOutputChannel,
  captures: ToolCaptures,
  target: ToolTarget | undefined,
  token: vscode.CancellationToken,
  leases: Lease[],
): ToolHost {
  const session = target?.session;
  return {
    detailParams: session ? (frame) => session.detailParams(frame) : undefined,
    compare: target
      ? async (other, open) => {
          // (a relative path is next to the capture being compared first)
          const uri = await resolveToolCapture(other, provider, context, target.uri);
          if (typeof uri === "string") {
            return uri;
          }
          const name = path.basename(target.uri.fsPath);
          if (uri.fsPath === target.uri.fsPath) {
            return `That is ${name} itself: name another capture.`;
          }
          const backend = session?.backend ?? target.backend;
          const [theirs, mine] = await Promise.all([
            captureProfile(provider, context, log, uri, token),
            session
              ? session.profile(token)
              : backend?.request("capture_profile", {}, { timeoutMs: 0, cancellation: token }),
          ]);
          if (!backend?.running || !mine) {
            return `${name} is still being read (or captured): try again when it's done.`;
          }
          const otherName = path.basename(uri.fsPath);
          const [before, after, names] =
            open === "before"
              ? [mine, theirs, [name, otherName]]
              : [theirs, mine, [otherName, name]];
          log.info(`compare tool: ${names[0]} (before) with ${names[1]} (after)`);
          return backend.request<CaptureDiff>("compare_profiles", { before, after, names });
        }
      : undefined,
    open: async (capture) => {
      const found = await toolTarget(provider, context, captures, capture, leases);
      if (typeof found === "string") {
        return found;
      }
      if (!found.backend?.running) {
        return `${path.basename(found.uri.fsPath)} is still loading in PCAP Lens: try again in a moment.`;
      }
      return {
        backend: found.backend,
        host: toolHost(provider, context, log, captures, found, token, leases),
      };
    },
  };
}

/** Until `get` gives a value, polling, at most `ms` (undefined when it never does or `token` is cancelled). */
async function waitFor<T>(
  get: () => T | undefined,
  ms: number,
  token?: vscode.CancellationToken,
): Promise<T | undefined> {
  const end = Date.now() + ms;
  for (;;) {
    const value = get();
    if (value !== undefined || Date.now() > end || token?.isCancellationRequested) {
      return value;
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
}

/**
 * The read-only tools (aiTools.ts) as VS Code language model tools, so any
 * chat that uses tools (Copilot's agent mode, the PCAP Lens agent, other
 * participants) can ask the open capture, or the capture a `capture`
 * argument names (one the user attached); @pcap runs the same tools itself.
 * The viewer tools (pcap_apply_filter, pcap_go_to_packet) act on the viewer
 * after the user confirms, opening the named capture first. One stand-in
 * table for every capture these tools read in this window, so a token means
 * the same address whichever capture a conversation looks at. Skipped
 * without the API.
 */
function registerLanguageModelTools(
  context: vscode.ExtensionContext,
  provider: PcapEditorProvider,
  log: vscode.LogOutputChannel,
  captures: ToolCaptures,
): void {
  const runtime = toolsRuntime();
  if (!runtime) {
    log.info("language model tools API not available: PCAP tools not registered");
    return;
  }
  const register = (name: string, tool: Parameters<typeof runtime.registerTool>[1]) => {
    try {
      context.subscriptions.push(runtime.registerTool(name, tool));
    } catch (err) {
      log.warn(`could not register the ${name} tool: ${(err as Error)?.message ?? err}`);
    }
  };
  /** The active capture, if it is loaded. */
  const active = (): ToolTarget | undefined => {
    const session = provider.activeSession;
    const backend = session?.backend;
    return session?.openInfo && backend?.running
      ? { uri: session.uri, backend, session }
      : undefined;
  };
  let masker: AddressMasker | undefined;
  /** The window's stand-ins (renewed when pcapViewer.ai.pseudonymizeAddresses changes). */
  const stand = (): AddressMasker => {
    const on = pseudonymizing();
    if (!masker || masker.enabled !== on) {
      masker = new AddressMasker(on);
    }
    return masker;
  };
  const NO_CAPTURE = "No capture is open in PCAP Lens: open one, or name a capture file (capture).";
  for (const spec of PCAP_TOOLS) {
    register(spec.name, {
      prepareInvocation: (options) => ({
        invocationMessage: describeToolCall(spec.name, stand().restoreDeep(options.input)),
      }),
      invoke: async (options, token) => {
        const m = stand();
        const input = m.restoreDeep(options.input);
        const target = active();
        if (!target && !captureArg(input)) {
          return runtime.result(NO_CAPTURE);
        }
        const leases: Lease[] = [];
        let result;
        try {
          result = await runTool(
            spec.name,
            input,
            target?.backend ?? NO_BACKEND,
            toolConsent(),
            TOOL_LIMITS,
            toolHost(provider, context, log, captures, target, token, leases),
          );
        } finally {
          release(leases);
        }
        m.learnNames(result.names ?? []);
        return runtime.result(withStandInNote(m, m.mask(result.text)));
      },
    });
  }
  /** The viewer a viewer tool acts on: the named capture's (opened first), else the active one. */
  const viewer = async (
    input: unknown,
    token: vscode.CancellationToken,
  ): Promise<PcapEditorSession | string> => {
    const capture = captureArg(input);
    if (!capture) {
      return active()?.session ?? NO_CAPTURE;
    }
    const uri = await resolveToolCapture(capture, provider, context);
    if (typeof uri === "string") {
      return uri;
    }
    let session = viewerOf(provider, uri);
    if (!session) {
      await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
      session = await waitFor(() => viewerOf(provider, uri), 120_000, token);
    }
    return session ?? `Couldn't open ${path.basename(uri.fsPath)} in PCAP Lens.`;
  };
  /** The capture a viewer tool's confirmation names. */
  const viewerName = (input: unknown): string => {
    const capture = captureArg(input);
    const active = provider.activeSession;
    return capture
      ? path.basename(capture)
      : active
        ? path.basename(active.uri.fsPath)
        : "the capture";
  };
  const opening = (input: unknown): string => {
    const capture = captureArg(input);
    return capture &&
      !provider.allSessions.some((s) => path.basename(s.uri.fsPath) === path.basename(capture))
      ? `Open ${path.basename(capture)} in PCAP Lens, then `
      : "";
  };
  const [applyFilter, goToPacket] = VIEWER_TOOLS;
  register(applyFilter.name, {
    prepareInvocation: (options) => {
      const input = stand().restoreDeep(options.input);
      const filter = viewerFilter(input);
      const first = opening(input);
      return {
        invocationMessage: filter ? `Applying ${filter}` : "Clearing the display filter",
        confirmationMessages: {
          title: filter ? "Apply this display filter?" : "Clear the display filter?",
          message: filter
            ? new vscode.MarkdownString(
                `${first}${first ? "apply" : "Apply"} in ${viewerName(input)}:`,
              ).appendCodeblock(filter, "")
            : `${first}${first ? "show" : "Show"} every packet of ${viewerName(input)}.`,
        },
      };
    },
    invoke: async (options, token) => {
      const m = stand();
      const input = m.restoreDeep(options.input);
      const session = await viewer(input, token);
      if (typeof session === "string") {
        return runtime.result(m.mask(session));
      }
      const filter = viewerFilter(input);
      if (filter) {
        const error = await session.validateFilter(filter);
        if (error) {
          return runtime.result(m.mask(`Not applied: tshark refuses \`${filter}\`: ${error}`));
        }
      }
      session.applyFilter(filter);
      log.info(`AI tool ${applyFilter.name}: ${filter || "(cleared)"}`);
      const name = path.basename(session.uri.fsPath);
      return runtime.result(
        m.mask(filter ? `Applied \`${filter}\` in ${name}.` : `Cleared ${name}'s display filter.`),
      );
    },
  });
  register(goToPacket.name, {
    prepareInvocation: (options) => {
      const input = stand().restoreDeep(options.input);
      const packet = viewerPacket(input);
      const first = opening(input);
      return {
        invocationMessage: `Going to packet ${packet ?? "?"}`,
        confirmationMessages: {
          title: "Go to this packet?",
          message: `${first}${first ? "select" : "Select"} packet ${packet ?? "?"} of ${viewerName(input)} and show its details.`,
        },
      };
    },
    invoke: async (options, token) => {
      const input = stand().restoreDeep(options.input);
      const session = await viewer(input, token);
      if (typeof session === "string") {
        return runtime.result(stand().mask(session));
      }
      const packet = viewerPacket(input);
      if (!packet) {
        return runtime.result("Give the packet number (packet).");
      }
      // (A capture just opened may still be reading its packets.)
      const total = await waitFor(
        () => {
          const frames = session.openInfo?.frames ?? 0;
          return frames >= packet || (session.openInfo && !session.openInfo.indexing)
            ? frames
            : undefined;
        },
        60_000,
        token,
      );
      if (!total || packet > total) {
        return runtime.result(
          `No packet ${packet}: ${path.basename(session.uri.fsPath)} has packets 1–${total || "?"}.`,
        );
      }
      session.goTo(packet);
      return runtime.result(`Selected packet ${packet} in ${path.basename(session.uri.fsPath)}.`);
    },
  });
}

/** pcap_apply_filter's filter ("" clears). */
function viewerFilter(input: unknown): string {
  const filter = (input as { filter?: unknown } | undefined)?.filter;
  return typeof filter === "string" ? filter.trim() : "";
}

/** pcap_go_to_packet's packet number, if it is one. */
function viewerPacket(input: unknown): number | undefined {
  const packet = (input as { packet?: unknown } | undefined)?.packet;
  return typeof packet === "number" && Number.isInteger(packet) && packet > 0 ? packet : undefined;
}
