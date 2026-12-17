import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { access, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadPrompt } from "../src/roles/runner.js";

const testDir = path.dirname(fileURLToPath(import.meta.url));

function distPromptPath(role: string): string {
  // Compiled test lives in dist/test; prompts ship to dist/src/roles/prompts.
  return path.resolve(testDir, "..", "src", "roles", "prompts", `${role}.txt`);
}

describe("role prompts", () => {
  it("ships real Technical Lead and Delivery Manager prompts, not the fallback", async () => {
    const lead = await loadPrompt("technical-lead");
    const dm = await loadPrompt("delivery-manager");

    assert.ok(lead.includes("Technical Lead"), "lead prompt must name the role mission");
    assert.ok(lead.includes("Mission:"), "lead prompt must be the full mission prompt");
    assert.ok(!lead.startsWith("You are the technical-lead for"), "lead prompt must not be the generic fallback");

    assert.ok(dm.includes("Delivery Manager"), "dm prompt must name the role mission");
    assert.ok(dm.includes("Mission:"), "dm prompt must be the full mission prompt");
    assert.ok(!dm.startsWith("You are the delivery-manager for"), "dm prompt must not be the generic fallback");
  });

  it("copies prompt assets into dist during build", async () => {
    for (const role of ["technical-lead", "delivery-manager"]) {
      const shipped = distPromptPath(role);
      await access(shipped);
      const onDisk = await readFile(shipped, "utf8");
      const loaded = await loadPrompt(role);
      assert.equal(onDisk.trim(), loaded.trim(), `${role} prompt in dist must match source`);
    }
  });

  it("embeds the peer + QA + Lead review policy and drops Copilot expectations", async () => {
    for (const role of ["technical-lead", "delivery-manager"]) {
      const prompt = (await readFile(distPromptPath(role), "utf8")).toLowerCase();
      assert.ok(!prompt.includes("copilot"), `${role} prompt must not reference Copilot`);
    }
    const lead = (await readFile(distPromptPath("technical-lead"), "utf8")).toLowerCase();
    assert.ok(lead.includes("peer review"), "lead prompt must require independent peer review");
    assert.ok(lead.includes("qa/security"), "lead prompt must require independent QA/security review");
    assert.ok(lead.includes("lead review of the exact head"), "lead prompt must require exact-head Lead review");
    assert.ok(lead.includes("self-approval"), "lead prompt must forbid self-approval");
  });
});
