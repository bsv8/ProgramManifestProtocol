/**
 * TypeScript stdin/stdout runner，供 scripts/interop-check.mjs 执行真正的跨语言门禁。
 * 输入输出均为一行 JSON；二进制字段使用小写 hex，Node ID 使用十进制字符串。
 */
import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  NodeBuilder,
  MAX_PROGRAM_OBJECT_SIZE,
  bytesToHex,
  newChannelPublicKey,
  newReleaseSalt,
  decodeNode,
  buildNodeSignatureInput,
  nodeIDFromDecimal,
  parseArtifact,
  parseDigestHex,
  parseStreamIDHex,
  masterSeedHash,
  resolveProgramReader,
  resolveProgramWithMaxBytes,
  verifyNodeObject,
  verifyProgramObject,
  buildProgramObject,
  buildProgramQuote,
  buildNodeRequest,
  buildControlError,
  decodeControl,
  verifyControl,
  controlSignatureInput,
  type ControlSigner
} from "./index.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { TestOnlyLocalNodeSigner } from "./testing/index.js";
import { ERROR_CODES, StreamSeedError } from "./protocol/errors.js";

interface Request {
  op?: string;
  program_cbor?: string;
  stream_id?: string;
  nodes?: string[];
  node_ids?: string[];
  node_seed_hashes?: string[];
  node_cbor?: string;
  data_hex?: string;
  max_bytes?: number;
  control_cbor?: string;
  control_kind?: number;
  remote_key?: string;
}

interface Response {
  ok?: boolean;
  code?: string;
  program_cbor?: string;
  stream_id?: string;
  nodes?: string[];
  node_ids?: string[];
  node_seed_hashes?: string[];
  kind?: number;
  seed_hash?: string;
  node_document_cbor?: string;
  node_signature_input?: string;
  publisher_node_signature?: string;
  media_container_cbor?: string;
  payload_hash?: string;
  refs?: Array<{ node_id: string; seed_hash: string }>;
  control_messages?: string[];
  control_cbor?: string;
  control_body_cbor?: string;
  control_signature_input?: string;
  control_signature?: string;
  control_remote_key?: string;
}

interface Vector {
  seed: string;
  program: {
    name: string;
    published_at_ms: string;
    description: string;
    cover_media_type: string;
    cover_bytes: string;
    release_salt: string;
    channel_publisher_key: string;
  };
  nodes: Array<{ kind: number; media_blocks: string[] }>;
}

interface ControlVector {
  version: number;
  seller_private_key: string;
  buyer_private_key: string;
  messages: Array<{ kind: number; cbor: string }>;
}

const vectorPath = process.env.STREAMSEED_VECTORS ?? fileURLToPath(new URL("../../testdata/v1/vectors.json", import.meta.url));
const vector = JSON.parse(readFileSync(vectorPath, "utf8")) as Vector;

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
      await verifyFixture(request);
      return {};
    case "resolver":
      await resolveFixture(request, false);
      return {};
    case "resolver_reader":
      await resolveFixture(request, true);
      return {};
    case "router":
      return routeFixture(request);
    case "seed_hash":
      return { seed_hash: bytesToHex(await masterSeedHash(hex(required(request.data_hex, "data_hex")))) };
    case "inspect":
      return inspectFixture(request);
    case "control_fixture":
      return controlFixture();
    case "control_verify":
      verifyControl(hex(required(request.control_cbor, "control_cbor")), request.control_kind as 1 | 2 | 3, hex(required(request.remote_key, "remote_key")));
      return {};
    case "control_inspect":
      return controlInspect(request);
    default:
      throw new StreamSeedError(ERROR_CODES.INVALID_LENGTH, `unknown runner op ${String(request.op)}`);
  }
}

async function generateFixture(): Promise<Response> {
  const signer = TestOnlyLocalNodeSigner.fromSeed(hex(vector.seed));
  const program = await buildProgramObject({
    name: vector.program.name,
    publishedAtMs: BigInt(vector.program.published_at_ms),
    nodePublisherKey: signer.publicKey(),
    description: vector.program.description,
    coverMediaType: vector.program.cover_media_type,
    coverBytes: hex(vector.program.cover_bytes),
    releaseSalt: newReleaseSalt(hex(vector.program.release_salt)),
    channelPublisherKey: newChannelPublicKey(hex(vector.program.channel_publisher_key))
  });
  const builder = new NodeBuilder(program.streamId, signer);
  const nodes: string[] = [];
  const nodeIds: string[] = [];
  const nodeSeedHashes: string[] = [];
  for (const expected of vector.nodes) {
    const built = expected.kind === 2
      ? await builder.buildNextData(expected.media_blocks.map(hex))
      : await builder.buildEnd();
    nodes.push(bytesToHex(built.objectBytes));
    nodeIds.push(built.document.nodeId.toString(10));
    nodeSeedHashes.push(bytesToHex(built.seedHash));
  }
  return {
    program_cbor: bytesToHex(program.bytes),
    stream_id: bytesToHex(program.streamId),
    nodes,
    node_ids: nodeIds,
    node_seed_hashes: nodeSeedHashes
  };
}

async function verifyFixture(request: Request): Promise<void> {
  const streamID = parseStreamIDHex(required(request.stream_id, "stream_id"));
  const programBytes = hex(required(request.program_cbor, "program_cbor"));
  const verified = await verifyProgramObject(streamID, programBytes);
  const nodes = request.nodes ?? [];
  const nodeIDs = request.node_ids ?? [];
  const nodeSeedHashes = request.node_seed_hashes ?? [];
  if (nodes.length !== nodeIDs.length || nodes.length !== nodeSeedHashes.length) {
    throw new StreamSeedError(ERROR_CODES.INVALID_LENGTH, "nodes, node_ids and node_seed_hashes must have equal length");
  }
  for (let index = 0; index < nodes.length; index += 1) {
    await verifyNodeObject(
      hex(nodes[index]!),
      parseDigestHex(nodeSeedHashes[index]!),
      nodeIDFromDecimal(nodeIDs[index]!),
      verified
    );
  }
}

async function resolveFixture(request: Request, streaming: boolean): Promise<void> {
  const streamID = parseStreamIDHex(required(request.stream_id, "stream_id"));
  const object = hex(required(request.program_cbor, "program_cbor"));
  const maxBytes = request.max_bytes ?? MAX_PROGRAM_OBJECT_SIZE;
  if (streaming) {
    await resolveProgramReader(streamID, async () => (async function* () {
      for (let offset = 0; offset < object.length; offset += 7) yield object.slice(offset, offset + 7);
    })(), maxBytes);
    return;
  }
  await resolveProgramWithMaxBytes(streamID, async () => new Uint8Array(object), maxBytes);
}

async function routeFixture(request: Request): Promise<Response> {
  const artifact = await parseArtifact(hex(required(request.node_cbor, "node_cbor")));
  return { kind: artifact.kind };
}

async function controlFixture(): Promise<Response> {
  const vectorPath = process.env.STREAMSEED_CONTROL_VECTORS ?? fileURLToPath(new URL("../../testdata/v1/control-vectors.json", import.meta.url));
  const fixture = JSON.parse(readFileSync(vectorPath, "utf8")) as ControlVector;
  const seller = controlSigner(fixture.seller_private_key);
  const buyer = controlSigner(fixture.buyer_private_key);
  const messages: string[] = [];
  for (const expected of fixture.messages) {
    const decoded = decodeControl(hex(expected.cbor));
    let built;
    if (decoded.kind === 1) built = await buildProgramQuote(decoded.quote!, seller);
    else if (decoded.kind === 2) built = await buildNodeRequest(decoded.request!, buyer);
    else built = await buildControlError(decoded.errorBody!, seller);
    messages.push(bytesToHex(built.bytes));
  }
  return { control_messages: messages };
}

function controlSigner(seedHex: string): ControlSigner {
  const seed = hex(seedHex);
  const publicKey = newChannelPublicKey(secp256k1.getPublicKey(seed, true));
  return {
    publicKey: () => publicKey,
    async signDigest(digest) {
      return secp256k1.sign(digest, seed, { prehash: false, lowS: true, format: "der" });
    }
  };
}

function controlInspect(request: Request): Response {
  const decoded = decodeControl(hex(required(request.control_cbor, "control_cbor")));
  const remoteKey = decoded.kind === 1
    ? decoded.quote!.sellerPublicKey
    : decoded.kind === 2
      ? decoded.request!.buyerPublicKey
      : decoded.errorBody!.sellerPublicKey;
  const verified = verifyControl(decoded.bytes, decoded.kind, remoteKey);
  return {
    control_cbor: bytesToHex(verified.bytes),
    control_body_cbor: bytesToHex(verified.bodyBytes),
    control_signature_input: bytesToHex(controlSignatureInput(verified.kind, verified.bodyBytes)),
    control_signature: bytesToHex(verified.signature),
    control_remote_key: bytesToHex(remoteKey)
  };
}

async function inspectFixture(request: Request): Promise<Response> {
  const decoded = await decodeNode(hex(required(request.node_cbor, "node_cbor")));
  return {
    node_document_cbor: bytesToHex(decoded.documentBytes),
    node_signature_input: bytesToHex(buildNodeSignatureInput(decoded.kind, decoded.documentBytes)),
    publisher_node_signature: bytesToHex(decoded.signature),
    media_container_cbor: bytesToHex(decoded.mediaContainer ?? new Uint8Array()),
    payload_hash: bytesToHex(decoded.document.payloadHash),
    refs: decoded.document.refs.map((ref) => ({ node_id: ref.nodeId.toString(10), seed_hash: bytesToHex(ref.seedHash) }))
  };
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
