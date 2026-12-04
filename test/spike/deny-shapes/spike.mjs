// What the TypeScript provider SDKs do with the gateway's deny, overload and stream-error shapes.
// Each call runs with the SDK's default retry policy against the mock (mock/main.go).
import { readFileSync } from "node:fs";
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import { BedrockRuntimeClient, InvokeModelCommand, InvokeModelWithResponseStreamCommand, ConverseStreamCommand } from "@aws-sdk/client-bedrock-runtime";

const BASE = process.env.MOCK ?? "http://127.0.0.1:18090";
const ver = (p) => JSON.parse(readFileSync(`node_modules/${p}/package.json`)).version;
const count = async () => Object.values(await (await fetch(`${BASE}/_count`)).json()).reduce((a, b) => a + b, 0);

async function run(sdk, kase, fn) {
  await count();
  const out = { lang: "node", sdk, case: kase };
  try {
    await fn();
    out.outcome = "no error";
  } catch (e) {
    out.outcome = e?.constructor?.name ?? String(e);
    out.status = e?.status ?? e?.$metadata?.httpStatusCode ?? null;
    out.message = String(e?.message ?? e).slice(0, 140);
  }
  out.gaps_s = await (await fetch(`${BASE}/_gaps`)).json();
  out.requests = await count();
  console.log(JSON.stringify(out));
}

const drain = async (it) => { for await (const _ of it) { /* consume */ } };
const msg = [{ role: "user", content: "hi" }];
const anth = (k) => new Anthropic({ apiKey: "x", baseURL: `${BASE}/${k}` });
const oai = (k) => new OpenAI({ apiKey: "x", baseURL: `${BASE}/${k}/v1` });
// The mock speaks HTTP/1.1; the client defaults to HTTP/2.
const br = (k) => new BedrockRuntimeClient({ region: "us-east-1", endpoint: `${BASE}/${k}`, requestHandler: new NodeHttpHandler(),
  credentials: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "x" } });

const A = `@anthropic-ai/sdk ${ver("@anthropic-ai/sdk")}`;
const O = `openai ${ver("openai")}`;
const B = `@aws-sdk/client-bedrock-runtime ${ver("@aws-sdk/client-bedrock-runtime")}`;
await run(A, "control: 500", () => anth("fail").messages.create({ model: "claude-x", max_tokens: 5, messages: msg }));
await run(A, "deny", () => anth("deny").messages.create({ model: "claude-x", max_tokens: 5, messages: msg }));
await run(A, "overload", () => anth("overload").messages.create({ model: "claude-x", max_tokens: 5, messages: msg }));
await run(A, "stream cut", async () => drain(await anth("stream").messages.create({ model: "claude-x", max_tokens: 5, messages: msg, stream: true })));
await run(O, "deny (chat)", () => oai("deny").chat.completions.create({ model: "gpt-4o", messages: msg }));
await run(O, "overload (chat)", () => oai("overload").chat.completions.create({ model: "gpt-4o", messages: msg }));
await run(O, "stream cut (chat)", async () => drain(await oai("stream").chat.completions.create({ model: "gpt-4o", messages: msg, stream: true })));
await run(O, "stream cut (responses)", async () => drain(await oai("stream").responses.create({ model: "gpt-4o", input: "hi", stream: true })));
await run(B, "deny (InvokeModel)", () => br("deny").send(new InvokeModelCommand({ modelId: "anthropic.claude-v2", body: "{}" })));
await run(B, "overload (InvokeModel)", () => br("overload").send(new InvokeModelCommand({ modelId: "anthropic.claude-v2", body: "{}" })));
await run(B, "stream cut (InvokeModelWithResponseStream)", async () => drain((await br("stream").send(new InvokeModelWithResponseStreamCommand({ modelId: "anthropic.claude-v2", body: "{}" }))).body));
await run(B, "stream cut (ConverseStream)", async () => drain((await br("stream").send(new ConverseStreamCommand({ modelId: "anthropic.claude-v2", messages: [{ role: "user", content: [{ text: "hi" }] }] }))).stream));
