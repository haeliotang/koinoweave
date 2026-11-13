// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const model = require("../../docs/research/ic-r0/prototype/model.js");
const vectorFile = path.join(__dirname, "../../docs/research/ic-r0/domain-pack-vectors.json");
const document = JSON.parse(fs.readFileSync(vectorFile, "utf8"));

function normalise(result) {
  return {
    status: result.status,
    code: result.code || null,
    packs: result.packs || (result.pack ? [result.pack] : null),
  };
}

function run(vector) {
  const state = model.initial();
  for (const setup of vector.setup) model.dispatch(state, setup);
  return normalise(model.dispatch(state, vector.command));
}

const results = document.vectors.map((vector) => ({
  id: vector.id,
  actual: run(vector),
  expected: {
    status: vector.expected.status,
    code: vector.expected.code || null,
    packs: vector.expected.packs || null,
  },
}));
const failed = results.filter(
  (item) =>
    item.actual.status !== item.expected.status ||
    item.actual.code !== item.expected.code ||
    JSON.stringify(item.actual.packs) !== JSON.stringify(item.expected.packs),
);
if (process.argv.includes("--json")) {
  process.stdout.write(JSON.stringify({implementation: "javascript", results: results}, null, 2) + "\n");
} else {
  if (failed.length) {
    console.error(JSON.stringify(failed, null, 2));
    process.exit(1);
  }
  console.log("IC-R0 JavaScript domain vectors OK:", results.length, "vectors");
}
