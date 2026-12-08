"""What the Python provider SDKs do with the gateway's deny, overload and stream-error shapes.

Each call runs with the SDK's default retry policy against the mock (mock/main.go).
One JSON line per call: the exception the SDK raised and how many requests it sent.
"""
import json
import os
import sys
import urllib.request
from importlib.metadata import version

import anthropic
import boto3
import openai
from botocore.config import Config

BASE = os.environ.get("MOCK", "http://127.0.0.1:18090")


def count():
    with urllib.request.urlopen(BASE + "/_count") as r:
        return sum(json.load(r).values())


def run(sdk, case, fn):
    count()
    out = {"lang": "python", "sdk": sdk, "case": case}
    try:
        fn()
        out["outcome"] = "no error"
    except Exception as e:  # noqa: BLE001 - report whatever the SDK raised
        out["outcome"] = type(e).__name__
        out["status"] = getattr(e, "status_code", None)
        out["message"] = str(e)[:140]
    with urllib.request.urlopen(BASE + "/_gaps") as r:
        out["gaps_s"] = json.load(r)
    out["requests"] = count()
    print(json.dumps(out), flush=True)


def anthropic_client(kind):
    return anthropic.Anthropic(api_key="x", base_url=f"{BASE}/{kind}")


def openai_client(kind):
    return openai.OpenAI(api_key="x", base_url=f"{BASE}/{kind}/v1")


def aws(service, kind):
    return boto3.client(service, region_name="us-east-1", endpoint_url=f"{BASE}/{kind}",
                        aws_access_key_id="AKIDEXAMPLE", aws_secret_access_key="x",
                        config=Config(retries={"mode": "standard"}))


MSG = [{"role": "user", "content": "hi"}]


def drain(it):
    for _ in it:
        pass


run(f"anthropic {version('anthropic')}", "control: 500", lambda: anthropic_client("fail").messages.create(
    model="claude-x", max_tokens=5, messages=MSG))
run(f"anthropic {version('anthropic')}", "deny", lambda: anthropic_client("deny").messages.create(
    model="claude-x", max_tokens=5, messages=MSG))
run(f"anthropic {version('anthropic')}", "overload", lambda: anthropic_client("overload").messages.create(
    model="claude-x", max_tokens=5, messages=MSG))
run(f"anthropic {version('anthropic')}", "stream cut", lambda: drain(anthropic_client("stream").messages.create(
    model="claude-x", max_tokens=5, messages=MSG, stream=True)))
run(f"openai {version('openai')}", "deny (chat)", lambda: openai_client("deny").chat.completions.create(
    model="gpt-4o", messages=MSG))
run(f"openai {version('openai')}", "deny (responses)", lambda: openai_client("deny").responses.create(
    model="gpt-4o", input="hi"))
run(f"openai {version('openai')}", "overload (chat)", lambda: openai_client("overload").chat.completions.create(
    model="gpt-4o", messages=MSG))
run(f"openai {version('openai')}", "overload (responses)", lambda: openai_client("overload").responses.create(
    model="gpt-4o", input="hi"))
run(f"openai {version('openai')}", "stream cut (chat)", lambda: drain(openai_client("stream").chat.completions.create(
    model="gpt-4o", messages=MSG, stream=True)))
run(f"openai {version('openai')}", "stream cut (responses)", lambda: drain(openai_client("stream").responses.create(
    model="gpt-4o", input="hi", stream=True)))
B = f"boto3 {version('boto3')}"
run(B, "deny (invoke_model)", lambda: aws("bedrock-runtime", "deny").invoke_model(
    modelId="anthropic.claude-v2", body=b"{}"))
run(B, "deny (converse)", lambda: aws("bedrock-runtime", "deny").converse(
    modelId="anthropic.claude-v2", messages=[{"role": "user", "content": [{"text": "hi"}]}]))
run(B, "overload (invoke_model)", lambda: aws("bedrock-runtime", "overload").invoke_model(
    modelId="anthropic.claude-v2", body=b"{}"))
run(B, "overload (converse_stream)", lambda: aws("bedrock-runtime", "overload").converse_stream(
    modelId="anthropic.claude-v2", messages=[{"role": "user", "content": [{"text": "hi"}]}]))
run(B, "overload (sagemaker invoke_endpoint)", lambda: aws("sagemaker-runtime", "overload").invoke_endpoint(
    EndpointName="e", Body=b"{}"))
run(B, "stream cut (invoke_model_with_response_stream)", lambda: drain(aws("bedrock-runtime", "stream").invoke_model_with_response_stream(
    modelId="anthropic.claude-v2", body=b"{}")["body"]))
run(B, "stream cut (converse_stream)", lambda: drain(aws("bedrock-runtime", "stream").converse_stream(
    modelId="anthropic.claude-v2", messages=[{"role": "user", "content": [{"text": "hi"}]}])["stream"]))
run(B, "deny (sagemaker invoke_endpoint)", lambda: aws("sagemaker-runtime", "deny").invoke_endpoint(
    EndpointName="e", Body=b"{}"))
sys.exit(0)
