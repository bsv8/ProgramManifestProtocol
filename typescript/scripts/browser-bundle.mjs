import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

// 用 browser platform 打包生产入口，并执行生成的自包含 ESM；不依赖 Node 内置模块。
const result = await build({
  entryPoints: ["dist/index.js"],
  bundle: true,
  platform: "browser",
  format: "esm",
  target: "es2022",
  write: false,
  metafile: true,
  logLevel: "silent"
});

assert.equal(result.outputFiles.length, 1);
const bundle = result.outputFiles[0].text;
assert.ok(bundle.length > 0);
assert.deepEqual(Object.keys(result.metafile.inputs).filter((path) => path.startsWith("node:")), []);

const moduleURL = `data:text/javascript;base64,${Buffer.from(bundle).toString("base64")}`;
const sdk = await import(moduleURL);
const digest = sdk.sha256(new TextEncoder().encode("browser bundle"));
assert.equal(sdk.bytesToHex(digest), "be7ba6c05dba0c704bf393d6cd536a7a30d9f41df9506afacb67b2af1292b3c6");

const publicKey = sdk.newPublicKey(Uint8Array.from([
  0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
  0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
  0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
  0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
]));
const channelPublisherKey = sdk.newChannelPublicKey(Uint8Array.from(
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".match(/../g),
  (value) => Number.parseInt(value, 16)
));
const program = await sdk.buildProgramObject({
  name: "Browser bundle",
  publishedAtMs: 1n,
  nodePublisherKey: publicKey,
  description: "browser smoke test",
  coverMediaType: "image/jpeg",
  coverBytes: Uint8Array.of(0xff, 0xd8, 0xff, 0xd9),
  releaseSalt: sdk.newReleaseSalt(Uint8Array.from({ length: 32 }, (_, index) => index + 1)),
  channelPublisherKey
});
const verified = await sdk.verifyProgramObject(program.streamId, program.bytes);
assert.deepEqual(verified.streamId, program.streamId);
const artifact = await sdk.parseArtifact(program.bytes);
assert.equal(artifact.kind, 1);
assert.deepEqual(artifact.raw, program.bytes);

const manifestEntry = import.meta.resolve("streamseed/manifest");
assert.ok(manifestEntry.endsWith("/dist/manifest/index.js"), "streamseed/manifest export is not resolvable");
const manifestResult = await build({
  entryPoints: [fileURLToPath(manifestEntry)],
  bundle: true,
  platform: "browser",
  format: "esm",
  target: "es2022",
  write: false,
  metafile: true,
  logLevel: "silent"
});
assert.equal(manifestResult.outputFiles.length, 1);
assert.deepEqual(Object.keys(manifestResult.metafile.inputs).filter((path) => path.startsWith("node:")), []);
const manifestURL = `data:text/javascript;base64,${Buffer.from(manifestResult.outputFiles[0].text).toString("base64")}`;
const manifestSDK = await import(manifestURL);
assert.equal(manifestSDK.normalizeLanguageTag("ZH-hans-cn"), "zh-Hans-CN");
const manifestBytes = manifestSDK.encodeProgramManifest({
  schema: "bsv8.program-manifest",
  version: 1,
  kind: "live",
  title: "Browser manifest",
  description: "",
  cover: { mediaType: "image/png", data: Uint8Array.of(1) },
  source: { transport: "streamseed", sessionId: "live_browser" },
  tracks: { video: [{ id: "main", width: 1920, height: 1080 }], audio: [], subtitles: [] }
});
assert.equal(manifestSDK.decodeProgramManifest(manifestBytes).kind, "live");

console.log("browser bundle check passed");
