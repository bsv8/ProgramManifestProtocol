#!/usr/bin/env node
/**
 * 运行 Go/TypeScript stdin/stdout runner，覆盖：
 * - Go 实时生成 → TypeScript 验证
 * - TypeScript 实时生成 → Go 验证
 * - 两端对相同篡改输入返回相同错误码
 * - resolver（含流式受限读取）和 wire router 双向互验
 */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { strict as assert } from "node:assert";
import { fileURLToPath } from "node:url";
import path from "node:path";

const repoDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REQUEST_TIMEOUT_MS = 60_000;

const go = start("go", ["run", "./cmd/interop-go"]);
const ts = start("node", ["typescript/dist/interop-runner.js"]);

try {
  const goFixture = await request(go, { op: "fixture" });
  const tsFixture = await request(ts, { op: "fixture" });
  assertOK(goFixture, "Go fixture generation");
  assertOK(tsFixture, "TypeScript fixture generation");
  assert.deepEqual(
    { program_cbor: goFixture.program_cbor, stream_id: goFixture.stream_id, nodes: goFixture.nodes, node_ids: goFixture.node_ids, node_seed_hashes: goFixture.node_seed_hashes },
    { program_cbor: tsFixture.program_cbor, stream_id: tsFixture.stream_id, nodes: tsFixture.nodes, node_ids: tsFixture.node_ids, node_seed_hashes: tsFixture.node_seed_hashes },
    "live Go/TypeScript generation differs"
  );

  assertOK(await request(ts, { op: "verify", ...goFixture }), "TypeScript verifies Go-generated fixture");
  assertOK(await request(go, { op: "verify", ...tsFixture }), "Go verifies TypeScript-generated fixture");

  const alteredProgram = flipLastByte(goFixture.program_cbor);
  const alteredProgramRequest = { op: "verify", ...goFixture, program_cbor: alteredProgram };
  assertCode(await request(go, alteredProgramRequest), "STREAM_ID_MISMATCH", "Go altered ProgramInfo");
  assertCode(await request(ts, alteredProgramRequest), "STREAM_ID_MISMATCH", "TypeScript altered ProgramInfo");

  const alteredNodeList = [...goFixture.nodes];
  alteredNodeList[0] = flipLastByte(alteredNodeList[0]);
  const alteredNodeRequest = { op: "verify", ...goFixture, nodes: alteredNodeList };
  assertCode(await request(go, alteredNodeRequest), "SEED_HASH_MISMATCH", "Go altered Node");
  assertCode(await request(ts, alteredNodeRequest), "SEED_HASH_MISMATCH", "TypeScript altered Node");

  assertOK(await request(go, {
    op: "resolver",
    stream_id: tsFixture.stream_id,
    program_cbor: tsFixture.program_cbor
  }), "Go resolver consumes TypeScript ProgramInfo");
  assertOK(await request(ts, {
    op: "resolver",
    stream_id: goFixture.stream_id,
    program_cbor: goFixture.program_cbor
  }), "TypeScript resolver consumes Go ProgramInfo");
  assertOK(await request(go, {
    op: "resolver_reader",
    stream_id: tsFixture.stream_id,
    program_cbor: tsFixture.program_cbor,
    max_bytes: 1024 * 1024 + 128 * 1024
  }), "Go streaming resolver consumes TypeScript ProgramInfo");
  assertOK(await request(ts, {
    op: "resolver_reader",
    stream_id: goFixture.stream_id,
    program_cbor: goFixture.program_cbor,
    max_bytes: 1024 * 1024 + 128 * 1024
  }), "TypeScript streaming resolver consumes Go ProgramInfo");

  const smallLimit = Math.floor(goFixture.program_cbor.length / 4);
  assertCode(await request(go, { op: "resolver_reader", ...goFixture, max_bytes: smallLimit }), "FIELD_TOO_LARGE", "Go resolver limit");
  assertCode(await request(ts, { op: "resolver_reader", ...tsFixture, max_bytes: smallLimit }), "FIELD_TOO_LARGE", "TypeScript resolver limit");

  assert.equal((await request(go, { op: "router", node_cbor: tsFixture.nodes[0] })).kind, 2, "Go router rejected TS Node");
  assert.equal((await request(ts, { op: "router", node_cbor: goFixture.nodes[0] })).kind, 2, "TypeScript router rejected Go Node");
  assert.equal((await request(go, { op: "router", node_cbor: tsFixture.program_cbor })).kind, 1, "Go router rejected TS ProgramInfo");
  assert.equal((await request(ts, { op: "router", node_cbor: goFixture.program_cbor })).kind, 1, "TypeScript router rejected Go ProgramInfo");
  assertCode(await request(go, { op: "router", node_cbor: "a000" }), "INVALID_CBOR", "Go router malformed object");
  assertCode(await request(ts, { op: "router", node_cbor: "a000" }), "INVALID_CBOR", "TypeScript router malformed object");

  console.log("interop check passed: live generation, verification, tamper codes, resolver, streaming resolver, and router");
} finally {
  stop(go);
  stop(ts);
}

function start(command, args) {
  const child = spawn(command, args, { cwd: repoDir, stdio: ["pipe", "pipe", "pipe"] });
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  child.stderr.on("data", (chunk) => process.stderr.write(`[${command}] ${chunk}`));
  return { child, lines, iterator: lines[Symbol.asyncIterator]() };
}

async function request(runner, payload) {
  runner.child.stdin.write(`${JSON.stringify(payload)}\n`);
  let timeout;
  let next;
  try {
    next = await Promise.race([
      runner.iterator.next(),
      new Promise((_, reject) => {
        timeout = setTimeout(() => reject(new Error(`interop runner timed out after ${REQUEST_TIMEOUT_MS}ms`)), REQUEST_TIMEOUT_MS);
      })
    ]);
  } finally {
    clearTimeout(timeout);
  }
  if (next.done) throw new Error("interop runner exited before responding");
  return JSON.parse(next.value);
}

function assertOK(response, label) {
  assert.equal(response.ok, true, `${label} failed: ${response.code ?? "unknown"}`);
}

function assertCode(response, code, label) {
  assert.equal(response.ok, undefined, `${label} unexpectedly succeeded`);
  assert.equal(response.code, code, `${label} returned ${response.code ?? "no code"}, expected ${code}`);
}

function flipLastByte(value) {
  assert.equal(typeof value, "string");
  const last = Number.parseInt(value.slice(-2), 16);
  return `${value.slice(0, -2)}${(last ^ 1).toString(16).padStart(2, "0")}`;
}

function stop(runner) {
  runner.lines.close();
  runner.child.stdin.end();
  runner.child.kill();
}
