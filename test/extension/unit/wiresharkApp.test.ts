import * as assert from "node:assert/strict";
import {
  wiresharkArgs,
  wiresharkCandidates,
  wiresharkCaptureProblem,
  wiresharkFileFor,
  wiresharkProgram,
} from "../../../src/wiresharkApp";

suite("Open in Wireshark", () => {
  test("the program's name per platform", () => {
    assert.equal(wiresharkProgram("win32"), "Wireshark.exe");
    assert.equal(wiresharkProgram("darwin"), "Wireshark");
    assert.equal(wiresharkProgram("linux"), "wireshark");
  });

  test("Wireshark is looked for beside tshark first, then PATH, then install folders", () => {
    const linux = wiresharkCandidates("/opt/ws/bin/tshark", {
      platform: "linux",
      env: {},
      home: "/home/me",
      pathDirs: ["/usr/local/bin", "", "/usr/bin"],
    });
    assert.deepEqual(linux, [
      "/opt/ws/bin/wireshark",
      "/usr/local/bin/wireshark",
      "/usr/bin/wireshark",
      "/snap/bin/wireshark",
    ]);
    const mac = wiresharkCandidates("/Applications/Wireshark.app/Contents/MacOS/tshark", {
      platform: "darwin",
      env: {},
      home: "/Users/me",
      pathDirs: ["/opt/homebrew/bin"],
    });
    assert.deepEqual(mac, [
      "/Applications/Wireshark.app/Contents/MacOS/Wireshark",
      "/opt/homebrew/bin/Wireshark",
      "/opt/homebrew/bin/wireshark",
      "/Users/me/Applications/Wireshark.app/Contents/MacOS/Wireshark",
    ]);
    const win = wiresharkCandidates(undefined, {
      platform: "win32",
      env: { ProgramFiles: "D:\\Apps", "ProgramFiles(x86)": "D:\\Apps86" },
      home: "C:\\Users\\me",
      pathDirs: ["C:\\Tools"],
    });
    assert.deepEqual(win, [
      "C:\\Tools\\Wireshark.exe",
      "D:\\Apps\\Wireshark\\Wireshark.exe",
      "D:\\Apps86\\Wireshark\\Wireshark.exe",
      "C:\\Program Files\\Wireshark\\Wireshark.exe",
    ]);
  });

  test("a set path: quotes, ~, an app bundle or a folder lead to the program", () => {
    const where = (platform: string, dirs: string[] = []) => ({
      platform,
      home: platform === "win32" ? "C:\\Users\\me" : "/home/me",
      isDirectory: (p: string) => dirs.includes(p),
    });
    assert.equal(
      wiresharkFileFor(' "/Applications/Wireshark.app/" ', where("darwin")),
      "/Applications/Wireshark.app/Contents/MacOS/Wireshark",
    );
    assert.equal(wiresharkFileFor("~/ws/wireshark", where("linux")), "/home/me/ws/wireshark");
    assert.equal(
      wiresharkFileFor("D:\\Wireshark", where("win32", ["D:\\Wireshark"])),
      "D:\\Wireshark\\Wireshark.exe",
    );
    assert.equal(wiresharkFileFor("/usr/bin/wireshark", where("linux")), "/usr/bin/wireshark");
  });

  test("the capture opens with the viewer's profile, filter and packet", () => {
    assert.deepEqual(wiresharkArgs({ capture: "/c/a b.pcap" }), ["-r", "/c/a b.pcap"]);
    assert.deepEqual(
      wiresharkArgs({
        capture: "/c/x.pcapng",
        filter: '  http.host == "a b"  ',
        frame: 42,
        profile: "Lab",
      }),
      ["-C", "Lab", "-r", "/c/x.pcapng", "-Y", 'http.host == "a b"', "-g", "42"],
    );
    assert.deepEqual(wiresharkArgs({ capture: "x", filter: " ", frame: null, profile: "" }), [
      "-r",
      "x",
    ]);
    assert.deepEqual(wiresharkArgs({ capture: "x", frame: 0 }), ["-r", "x"]);
  });

  test("only a capture on disk opens in Wireshark", () => {
    assert.equal(wiresharkCaptureProblem("file", "a.pcap"), null);
    const problem = wiresharkCaptureProblem("vsls", "a.pcap");
    assert.match(problem ?? "", /a\.pcap isn't a file on disk \(vsls:\)/);
    assert.match(problem ?? "", /Open a copy/);
  });
});
