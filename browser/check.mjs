import { readFile } from "node:fs/promises";
import { join } from "node:path";
import assert from "node:assert/strict";
import { inspectWheel } from "./inspect.mjs";

const [directory, report] = process.argv.slice(2);
const { components } = JSON.parse(await readFile(report, "utf8"));
let count = 0;
for (const component of components) {
  for (const artifact of component.artifacts) {
    const bytes = await readFile(join(directory, artifact.wheel));
    const data = await inspectWheel(new File([bytes], artifact.wheel));
    assert.equal(data.sha256, artifact.sha256, artifact.wheel);
    assert.equal(data.expression || null, artifact.license_expression, artifact.wheel);
    count++;
  }
}
assert.ok(count > 0);
await assert.rejects(inspectWheel(new File(["invalid"], "bad.whl")));
console.log(`Matched CLI license expressions and SHA-256 for ${count} files.`);
