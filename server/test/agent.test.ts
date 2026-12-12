import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AGENT_FILES, loadAgent } from "../src/agent.js";

function fakeAgent(): string {
  const dir = mkdtempSync(join(tmpdir(), "fe-agent-"));
  for (const f of [...AGENT_FILES, "setup.ps1"]) writeFileSync(join(dir, f), `# ${f}\n`);
  return dir;
}

describe("agent files sent to PCs", () => {
  it("adds the UAC prompt tile DLL from credprov/bin when it was built", () => {
    const dir = fakeAgent();
    expect(loadAgent(dir).files.map((f) => f.name)).toEqual([...AGENT_FILES]);
    mkdirSync(join(dir, "credprov", "bin"), { recursive: true });
    writeFileSync(join(dir, "credprov", "bin", "FamilyElevateCP.dll"), Buffer.from([0x4d, 0x5a, 0x90, 0]));
    const dll = loadAgent(dir).files.find((f) => f.name === "FamilyElevateCP.dll");
    expect(dll?.data).toBe("TVqQAA==");
    expect(dll?.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("takes the DLL from next to the scripts in the image", () => {
    const dir = fakeAgent();
    writeFileSync(join(dir, "FamilyElevateCP.dll"), "MZ");
    expect(loadAgent(dir).files.at(-1)?.name).toBe("FamilyElevateCP.dll");
  });
});
