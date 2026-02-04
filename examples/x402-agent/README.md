# x402 Bedrock Agent Add-on (Minimal)

This example adds a single **paid HTTP** action to a Bedrock Agent and a **KMS-backed signer** Lambda for x402 payments.

## What you get
- `lambda/call_paid_http.py` – Bedrock Action Group handler that:
  1) calls a paid endpoint
  2) reads x402 payment requirements (JSON body or `payment-required` header)
  3) calls the signer
  4) retries with `X-PAYMENT`
- `signer/index.js` – KMS signer that returns `xPayment` for a requirement.

## Setup (minimal)
1) Deploy the signer Lambda (`signer/index.js`) with env vars:
   - `AWS_REGION`
   - `KMS_KEY_ID`
   - `PAYER_ADDRESS`
2) Create a Function URL for the signer (auth **NONE** for testing).
3) Deploy the action group Lambda (`lambda/call_paid_http.py`).
4) Set this env var on the action group Lambda:
   - `SIGNER_URL=https://<your-signer-function-url>`

## Bedrock Action Group function schema
```json
{
  "name": "callPaidHttp",
  "description": "Call an x402-protected HTTP endpoint and pay automatically",
  "parameters": {
    "url": { "type": "string", "description": "Full URL", "required": true },
    "method": { "type": "string", "description": "HTTP method", "required": false },
    "headers": { "type": "string", "description": "Optional JSON string of headers", "required": false },
    "body": { "type": "string", "description": "Optional body (stringified JSON)", "required": false }
  }
}
```

## Test input (Agent Test console)
```json
{"url":"https://www.basehub.fun/api/x402-payment","method":"POST","headers":"{\"Content-Type\":\"application/json\"}","body":"{\"category\":\"Trading\"}"}
```

## Notes
- `payment-required` headers are base64-encoded JSON (x402 v2); the handler supports both header and JSON body.
- The signer supports `network` in `eip155:8453` format and `amount` vs `maxAmountRequired`.
