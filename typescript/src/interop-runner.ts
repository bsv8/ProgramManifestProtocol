/**
 * TypeScript stdin/stdout runner，供 scripts/interop-check.mjs 执行真正的跨语言门禁。
 * 输入输出均为一行 JSON；二进制字段使用小写 hex，Node ID 使用十进制字符串。
 */
import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";
import {
  NodeBuilder,
  bytesToHex,
  newDigest,
  newReleaseSalt,
  parseStreamIDHex,
  parseArtifact,
  resolveProgramReader,
  resolveProgramWithMaxBytes,
  verifyNode,
  verifyProgramObject,
  buildProgramObject
} from "./index.js";
import { TestOnlyLocalNodeSigner } from "./testing/index.js";
import { ERROR_CODES, StreamSeedError } from "./protocol/errors.js";

interface Request {
  /** runner 操作名：fixture、verify、resolver、resolver_reader 或 router。 */
  op?: string;
  /** 完整 ProgramInfo deterministic-CBOR 的 hex。 */
  program_cbor?: string;
  /** 目标 stream ID 的 64 字符 hex。 */
  stream_id?: string;
  /** 完整 Node CBOR 的 hex 列表。 */
  nodes?: string[];
  /** router 待读取的完整对象 hex。 */
  node_cbor?: string;
  /** resolver 的受限读取字节上限。 */
  max_bytes?: number;
}

interface Response {
  /** 操作是否成功；失败时返回 code。 */
  ok?: boolean;
  /** 跨语言比较用的稳定错误代码。 */
  code?: string;
  /** fixture 生成的 ProgramInfo hex。 */
  program_cbor?: string;
  /** fixture 生成的 stream ID hex。 */
  stream_id?: string;
  /** fixture 生成的 Node hex 列表。 */
  nodes?: string[];
  /** router 识别出的 wire Kind。 */
  kind?: number;
}

interface Vector {
  seed: string;
  program: {
    name: string;
    published_at_ms: string;
    description: string;
    cover_seed_hash: string;
    release_salt: string;
  };
  nodes: Array<{ kind: number; payload: string }>;
}

const vector = JSON.parse(readFileSync(new URL("../../testdata/v1/vectors.json", import.meta.url), "utf8")) as Vector;

const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of input) {
  if (line.trim().length === 0) continue;
  let response: Response;
  try {
    const request = JSON.parse(line) as Request;
    response = { ok: true, ...(await handle(request)) };
  } catch (error) {
    response = { code: errorCode(error) };
  }
  process.stdout.write(`${JSON.stringify(response)}\n`);
}

async function handle(request: Request): Promise<Response> {
  switch (request.op) {
    case "fixture":
      return generateFixture();
    case "verify":
      verifyFixture(request);
      return {};
    case "resolver":
      await resolveFixture(request, false);
      return {};
    case "resolver_reader":
      await resolveFixture(request, true);
      return {};
    case "router":
      return routeFixture(request);
    default:
      throw new StreamSeedError(ERROR_CODES.INVALID_LENGTH, `unknown runner op ${String(request.op)}`);
  }
}

async function generateFixture(): Promise<Response> {
  const signer = TestOnlyLocalNodeSigner.fromSeed(hex(vector.seed));
  const program = buildProgramObject({
    name: vector.program.name,
    publishedAtMs: BigInt(vector.program.published_at_ms),
    publisherPublicKey: signer.publicKey(),
    description: vector.program.description,
    coverSeedHash: newDigest(hex(vector.program.cover_seed_hash)),
    releaseSalt: newReleaseSalt(hex(vector.program.release_salt))
  });
  const builder = new NodeBuilder(program.streamId, signer);
  const nodes: string[] = [];
  for (const expected of vector.nodes) {
    const built = expected.kind === 2
      ? await builder.buildNextData(hex(expected.payload))
      : await builder.buildEnd();
    nodes.push(bytesToHex(built.objectBytes));
  }
  return { program_cbor: bytesToHex(program.bytes), stream_id: bytesToHex(program.streamId), nodes };
}

function verifyFixture(request: Request): void {
  const streamID = parseStreamIDHex(required(request.stream_id, "stream_id"));
  const programBytes = hex(required(request.program_cbor, "program_cbor"));
  const verified = verifyProgramObject(streamID, programBytes);
  for (const nodeHex of request.nodes ?? []) verifyNode(hex(nodeHex), streamID, verified);
}

async function resolveFixture(request: Request, streaming: boolean): Promise<void> {
  const streamID = parseStreamIDHex(required(request.stream_id, "stream_id"));
  const object = hex(required(request.program_cbor, "program_cbor"));
  const maxBytes = request.max_bytes ?? 128 * 1024;
  if (streaming) {
    await resolveProgramReader(streamID, async () => (async function* () {
      for (let offset = 0; offset < object.length; offset += 7) yield object.slice(offset, offset + 7);
    })(), maxBytes);
    return;
  }
  await resolveProgramWithMaxBytes(streamID, async () => new Uint8Array(object), maxBytes);
}

function routeFixture(request: Request): Response {
  const artifact = parseArtifact(hex(required(request.node_cbor, "node_cbor")));
  return { kind: artifact.kind };
}

function required(value: string | undefined, name: string): string {
  if (typeof value !== "string") throw new StreamSeedError(ERROR_CODES.INVALID_LENGTH, `${name} is required`);
  return value;
}

function hex(value: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(value) || value.length % 2 !== 0) {
    throw new StreamSeedError(ERROR_CODES.INVALID_HASH_ENCODING, "runner hex field is invalid");
  }
  const output = new Uint8Array(value.length / 2);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

function errorCode(error: unknown): string {
  if (error instanceof StreamSeedError) return error.code;
  if (typeof error === "object" && error !== null && "code" in error && typeof error.code === "string") return error.code;
  return "INTERNAL_ERROR";
}
