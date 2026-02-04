import base64
import json
import os

import requests


def _decode_payment_required_header(value):
    if not value:
        return None
    try:
        return json.loads(base64.b64decode(value).decode("utf-8"))
    except Exception:
        return None


def call_paid_http(url, method=None, headers=None, body=None):
    signer_url = os.environ.get("SIGNER_URL")
    if not signer_url:
        return {"error": "SIGNER_URL environment variable is not set"}

    if not url:
        return {"error": "Missing url"}

    request_headers = headers or {}
    request_method = (method or "GET").upper()

    response = requests.request(
        request_method,
        url,
        headers=request_headers,
        data=body,
        timeout=30,
    )

    if response.status_code != 402:
        return {"status": response.status_code, "body": response.text}

    payment_request = None
    try:
        payment_request = response.json()
    except Exception:
        payment_request = None

    if not payment_request:
        payment_request = _decode_payment_required_header(
            response.headers.get("payment-required")
        )

    if not payment_request:
        return {
            "error": "Payment required but no payment details provided",
            "status": response.status_code,
            "body": response.text,
        }

    accepts = payment_request.get("accepts") or []
    if not accepts:
        return {
            "error": "Payment required but no accepts requirements provided",
            "status": response.status_code,
            "body": response.text,
        }

    signer_payload = {"paymentRequirements": accepts[0]}
    x402_version = payment_request.get("x402Version")
    if x402_version is not None:
        signer_payload["x402Version"] = x402_version

    signer_response = requests.post(
        signer_url,
        json=signer_payload,
        timeout=30,
    )
    signer_response.raise_for_status()
    signer_json = signer_response.json()
    x_payment = signer_json.get("xPayment")
    if not x_payment:
        return {"error": "Signer did not return xPayment"}

    paid_headers = dict(request_headers)
    paid_headers["X-PAYMENT"] = x_payment
    paid_response = requests.request(
        request_method,
        url,
        headers=paid_headers,
        data=body,
        timeout=30,
    )

    return {"status": paid_response.status_code, "body": paid_response.text}


def lambda_handler(event, _context):
    # Bedrock Action Group format
    function = event.get("function")
    if function != "callPaidHttp":
        return {
            "response": {
                "actionGroup": event.get("actionGroup"),
                "function": function,
                "functionResponse": {
                    "responseBody": {"TEXT": {"body": "Unsupported function"}}
                },
            },
            "messageVersion": event.get("messageVersion"),
        }

    parameters = {param["name"]: param["value"] for param in event["parameters"]}
    url = parameters.get("url")
    method = parameters.get("method")
    headers_raw = parameters.get("headers")
    body = parameters.get("body")

    headers = {}
    if headers_raw:
        try:
            headers = json.loads(headers_raw)
        except Exception:
            headers = {}

    result = call_paid_http(url, method=method, headers=headers, body=body)
    response_body = {"TEXT": {"body": json.dumps(result)}}
    return {
        "response": {
            "actionGroup": event.get("actionGroup"),
            "function": function,
            "functionResponse": {"responseBody": response_body},
        },
        "messageVersion": event.get("messageVersion"),
    }
