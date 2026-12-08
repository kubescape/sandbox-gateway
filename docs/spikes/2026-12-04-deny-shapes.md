---
type: spike
status: done
scope: repo
---

# Spike: provider-shaped deny and stream errors (SUB-9951)

**Question.** When the gateway blocks a request, or ends a stream it cut, does each provider's SDK raise its own permission or stream error, and does it do so without retrying?

**Answer: yes, for every SDK tried.** The overload shape, added after (SUB-10324), was checked the same way: every SDK raised its own overload error after retrying it twice (3 requests). With `Retry-After: 2` (and `retry-after-ms: 2000` for Anthropic and OpenAI) the Anthropic, OpenAI and Node AWS SDKs waited 2.0 s before each retry (the 500 control: 0.4 to 0.9 s); boto3 ignored it. The mock's `GET /_gaps` gives the gaps. A blocked request raised the SDK's permission error after exactly one request: Anthropic `PermissionDeniedError`, OpenAI `PermissionDeniedError`, AWS `AccessDeniedException`. A cut stream raised an error carrying the gateway's message, after the events sent before it. No SDK retried either one.

## Setup

`test/spike/deny-shapes/run.sh` builds `mock/`, a local HTTP server that answers with the rule evaluator's `DenyResponse` and `StreamError` over `pkg/providers.Registry`, so the bytes are exactly what the processor sends. Under `/deny` every request gets the 403; under `/overload` the overload answer for the provider's host; under `/stream` a normal stream starts (Anthropic `message_start`, a text block and a delta; an OpenAI chat chunk or `response.created`; a Bedrock `chunk` or `messageStart` event) and then ends with the stream-error frame; under `/fail` every request gets a 500. The mock counts requests per call. Each SDK ran with its default retry policy (boto3 in standard mode), on a laptop, with no provider called.

## Results

| SDK | Call | Raised | Requests |
|---|---|---|---|
| Python `anthropic` 2.17.0 | 500 (control) | `InternalServerError` | 3 |
| | blocked | `PermissionDeniedError` (403, `permission_error`) | 1 |
| | stream cut | `APIStatusError` with the message (`api_error`) | 1 |
| Python `openai` 3.63.0 | blocked, Chat Completions and Responses | `PermissionDeniedError` (403) | 1 |
| | stream cut, Chat Completions and Responses | `APIError` with the message | 1 |
| Python `boto3` 1.44.18 | blocked, `invoke_model` and `converse` | `AccessDeniedException` | 1 |
| | blocked, SageMaker `invoke_endpoint` | `ClientError` (`AccessDeniedException`) | 1 |
| | stream cut, `invoke_model_with_response_stream` and `converse_stream` | `EventStreamError` (`internalServerException`) | 1 |
| Node `@anthropic-ai/sdk` 1.17.0 | 500 (control) | `InternalServerError` | 3 |
| | blocked | `PermissionDeniedError` (403) | 1 |
| | stream cut | `APIError` with the message | 1 |
| Node `openai` 7.69.0 | blocked, Chat Completions | `PermissionDeniedError` (403) | 1 |
| | stream cut, Chat Completions and Responses | `APIError` with the message | 1 |
| Node `@aws-sdk/client-bedrock-runtime` 3.1184.0 | blocked, `InvokeModel` | `AccessDeniedException` (403) | 1 |
| Python `anthropic` 2.17.0 | overloaded | `OverloadedError` (529, `overloaded_error`) | 3 |
| Python `openai` 3.63.0 | overloaded, Chat Completions and Responses | `InternalServerError` (503) | 3 |
| Python `boto3` 1.44.18 | overloaded, `invoke_model` and `converse_stream` | `ServiceUnavailableException` | 3 |
| | overloaded, SageMaker `invoke_endpoint` | `ServiceUnavailable` (the SageMaker runtime's modeled 503) | 3 |
| Node `@anthropic-ai/sdk` 1.17.0 | overloaded | `OverloadedError` (529) | 3 |
| Node `openai` 7.69.0 | overloaded, Chat Completions | `InternalServerError` (503) | 3 |
| Node `@aws-sdk/client-bedrock-runtime` 3.1184.0 | overloaded, `InvokeModel` | `ServiceUnavailableException` (503) | 3 |
| | stream cut, `InvokeModelWithResponseStream` and `ConverseStream` | `InternalServerException` | 1 |

The 500 control shows that the count sees retries. The Go SDKs (`anthropic-sdk-go` 1.84.0, `openai-go` v3.108.0, `aws-sdk-go-v2` `bedrockruntime` 1.64.2) are covered by `pkg/providers/sdk_test.go` in the unit tests, with the same result.

## Notes

- The Node Bedrock client speaks HTTP/2 by default; the spike gives it `NodeHttpHandler` because the mock is plain HTTP/1.1. Through the gateway, Envoy negotiates the protocol.
- The `x-amzn-ErrorType` value is the bare `AccessDeniedException`, which every AWS SDK above read as the error code.
- The stream frame goes only on SSE and AWS event-stream responses. A stalled non-streaming response ends with no frame.
- Not covered: Google's SDKs and the other providers with no known shape, which get the generic 403.
