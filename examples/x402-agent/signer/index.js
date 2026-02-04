const crypto = require("crypto");
const { KMSClient, SignCommand } = require("@aws-sdk/client-kms");
const { hashTypedData, recoverAddress, concatHex, pad, toHex } = require("viem");

const kms = new KMSClient({ region: process.env.AWS_REGION });

const KMS_KEY_ID = process.env.KMS_KEY_ID;
const PAYER_ADDRESS = process.env.PAYER_ADDRESS;
const NETWORK_CHAIN_IDS = {
  base: 8453,
  "base-sepolia": 84532,
  optimism: 10,
  "optimism-sepolia": 11155420,
  polygon: 137,
};

function getUnixTimeSeconds() {
  return Math.floor(Date.now() / 1000);
}

function createNonce() {
  return `0x${crypto.randomBytes(32).toString("hex")}`;
}

function decodeDerSignature(der) {
  const buffer = Buffer.isBuffer(der) ? der : Buffer.from(der);
  if (buffer[0] !== 0x30) {
    throw new Error("Invalid DER signature");
  }
  let offset = 2;
  if (buffer[offset] !== 0x02) {
    throw new Error("Invalid DER signature (r)");
  }
  const rLen = buffer[offset + 1];
  let r = buffer.slice(offset + 2, offset + 2 + rLen);
  offset = offset + 2 + rLen;
  if (buffer[offset] !== 0x02) {
    throw new Error("Invalid DER signature (s)");
  }
  const sLen = buffer[offset + 1];
  let s = buffer.slice(offset + 2, offset + 2 + sLen);
  if (r.length === 33 && r[0] === 0x00) {
    r = r.slice(1);
  }
  if (s.length === 33 && s[0] === 0x00) {
    s = s.slice(1);
  }
  return { r, s };
}

function rsvToSignature({ r, s, v }) {
  const rHex = pad(`0x${r.toString("hex")}`, { size: 32 });
  const sHex = pad(`0x${s.toString("hex")}`, { size: 32 });
  const vHex = toHex(v);
  return concatHex([rHex, sHex, vHex]);
}

async function signWithKms(digest) {
  if (!KMS_KEY_ID) {
    throw new Error("KMS_KEY_ID is required");
  }
  const response = await kms.send(
    new SignCommand({
      KeyId: KMS_KEY_ID,
      Message: Buffer.from(digest.slice(2), "hex"),
      MessageType: "DIGEST",
      SigningAlgorithm: "ECDSA_SHA_256",
    }),
  );
  return response.Signature;
}

function buildTypedData({ authorization, paymentRequirements }) {
  const name = paymentRequirements.extra?.name;
  const version = paymentRequirements.extra?.version;
  if (!name || !version) {
    throw new Error("paymentRequirements.extra.name and .version are required");
  }

  return {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    primaryType: "TransferWithAuthorization",
    domain: {
      name,
      version,
      chainId: paymentRequirements.chainId,
      verifyingContract: paymentRequirements.asset,
    },
    message: authorization,
  };
}

async function createPaymentHeader(paymentRequirements, x402Version) {
  if (!PAYER_ADDRESS) {
    throw new Error("PAYER_ADDRESS is required");
  }
  if (!paymentRequirements.maxAmountRequired && paymentRequirements.amount) {
    paymentRequirements.maxAmountRequired = paymentRequirements.amount;
  }
  if (!paymentRequirements.chainId) {
    if (
      typeof paymentRequirements.network === "string" &&
      paymentRequirements.network.startsWith("eip155:")
    ) {
      const parsed = Number(paymentRequirements.network.split(":")[1]);
      if (!Number.isNaN(parsed)) {
        paymentRequirements.chainId = parsed;
      }
    }
  }
  if (!paymentRequirements.chainId) {
    paymentRequirements.chainId = NETWORK_CHAIN_IDS[paymentRequirements.network];
  }
  if (!paymentRequirements.chainId) {
    throw new Error("Unable to resolve chainId for paymentRequirements.network");
  }

  const now = getUnixTimeSeconds();
  const authorization = {
    from: PAYER_ADDRESS,
    to: paymentRequirements.payTo,
    value: paymentRequirements.maxAmountRequired,
    validAfter: `${now - 600}`,
    validBefore: `${now + paymentRequirements.maxTimeoutSeconds}`,
    nonce: createNonce(),
  };

  const typedData = buildTypedData({ authorization, paymentRequirements });
  const digest = hashTypedData(typedData);
  const derSignature = await signWithKms(digest);
  const { r, s } = decodeDerSignature(derSignature);

  const vCandidates = [27, 28];
  let signature;
  for (const v of vCandidates) {
    const candidate = rsvToSignature({ r, s, v });
    const recovered = await recoverAddress({
      hash: digest,
      signature: candidate,
    });
    if (recovered.toLowerCase() === PAYER_ADDRESS.toLowerCase()) {
      signature = candidate;
      break;
    }
  }

  if (!signature) {
    throw new Error("Failed to derive a valid signature");
  }

  const payload = {
    x402Version: x402Version || 1,
    scheme: paymentRequirements.scheme,
    network: paymentRequirements.network,
    payload: {
      signature,
      authorization,
    },
  };

  return Buffer.from(JSON.stringify(payload)).toString("base64");
}

function parseEventBody(event) {
  if (!event) {
    return {};
  }

  let body = event.body;
  if (event.isBase64Encoded && typeof body === "string") {
    body = Buffer.from(body, "base64").toString("utf-8");
  }

  if (typeof body === "string") {
    try {
      return JSON.parse(body);
    } catch (error) {
      return { _parseError: error.message, _rawBody: body };
    }
  }

  if (body && typeof body === "object") {
    return body;
  }

  if (typeof event === "object") {
    return event;
  }

  return {};
}

exports.handler = async event => {
  const body = parseEventBody(event);
  if (body._parseError) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Invalid JSON body", details: body._parseError }),
    };
  }

  const paymentRequirements =
    body.paymentRequirements || (event && event.paymentRequirements);
  const x402Version = body.x402Version || paymentRequirements?.x402Version;
  if (!paymentRequirements) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Missing paymentRequirements" }),
    };
  }

  try {
    const xPayment = await createPaymentHeader(paymentRequirements, x402Version);
    return {
      statusCode: 200,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ xPayment }),
    };
  } catch (error) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: error.message }),
    };
  }
};
const crypto = require("crypto");
const { KMSClient, SignCommand } = require("@aws-sdk/client-kms");
const { hashTypedData, recoverAddress, concatHex, pad, toHex } = require("viem");

const kms = new KMSClient({ region: process.env.AWS_REGION });

const KMS_KEY_ID = process.env.KMS_KEY_ID;
const PAYER_ADDRESS = process.env.PAYER_ADDRESS;
const NETWORK_CHAIN_IDS = {
  base: 8453,
  "base-sepolia": 84532,
  optimism: 10,
  "optimism-sepolia": 11155420,
  polygon: 137,
};

function getUnixTimeSeconds() {
  return Math.floor(Date.now() / 1000);
}

function createNonce() {
  return `0x${crypto.randomBytes(32).toString("hex")}`;
}

function decodeDerSignature(der) {
  const buffer = Buffer.isBuffer(der) ? der : Buffer.from(der);
  if (buffer[0] !== 0x30) {
    throw new Error("Invalid DER signature");
  }
  let offset = 2;
  if (buffer[offset] !== 0x02) {
    throw new Error("Invalid DER signature (r)");
  }
  const rLen = buffer[offset + 1];
  let r = buffer.slice(offset + 2, offset + 2 + rLen);
  offset = offset + 2 + rLen;
  if (buffer[offset] !== 0x02) {
    throw new Error("Invalid DER signature (s)");
  }
  const sLen = buffer[offset + 1];
  let s = buffer.slice(offset + 2, offset + 2 + sLen);
  if (r.length === 33 && r[0] === 0x00) {
    r = r.slice(1);
  }
  if (s.length === 33 && s[0] === 0x00) {
    s = s.slice(1);
  }
  return { r, s };
}

function rsvToSignature({ r, s, v }) {
  const rHex = pad(`0x${r.toString("hex")}`, { size: 32 });
  const sHex = pad(`0x${s.toString("hex")}`, { size: 32 });
  const vHex = toHex(v);
  return concatHex([rHex, sHex, vHex]);
}

async function signWithKms(digest) {
  if (!KMS_KEY_ID) {
    throw new Error("KMS_KEY_ID is required");
  }
  const response = await kms.send(
    new SignCommand({
      KeyId: KMS_KEY_ID,
      Message: Buffer.from(digest.slice(2), "hex"),
      MessageType: "DIGEST",
      SigningAlgorithm: "ECDSA_SHA_256",
    }),
  );
  return response.Signature;
}

function buildTypedData({ authorization, paymentRequirements }) {
  const name = paymentRequirements.extra?.name;
  const version = paymentRequirements.extra?.version;
  if (!name || !version) {
    throw new Error("paymentRequirements.extra.name and .version are required");
  }

  return {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
      ],
    },
    primaryType: "TransferWithAuthorization",
    domain: {
      name,
      version,
      chainId: paymentRequirements.chainId,
      verifyingContract: paymentRequirements.asset,
    },
    message: authorization,
  };
}

async function createPaymentHeader(paymentRequirements, x402Version) {
  if (!PAYER_ADDRESS) {
    throw new Error("PAYER_ADDRESS is required");
  }
  if (!paymentRequirements.maxAmountRequired && paymentRequirements.amount) {
    paymentRequirements.maxAmountRequired = paymentRequirements.amount;
  }
  if (!paymentRequirements.chainId) {
    if (
      typeof paymentRequirements.network === "string" &&
      paymentRequirements.network.startsWith("eip155:")
    ) {
      const parsed = Number(paymentRequirements.network.split(":")[1]);
      if (!Number.isNaN(parsed)) {
        paymentRequirements.chainId = parsed;
      }
    }
  }
  if (!paymentRequirements.chainId) {
    paymentRequirements.chainId = NETWORK_CHAIN_IDS[paymentRequirements.network];
  }
  if (!paymentRequirements.chainId) {
    throw new Error("Unable to resolve chainId for paymentRequirements.network");
  }

  const now = getUnixTimeSeconds();
  const authorization = {
    from: PAYER_ADDRESS,
    to: paymentRequirements.payTo,
    value: paymentRequirements.maxAmountRequired,
    validAfter: `${now - 600}`,
    validBefore: `${now + paymentRequirements.maxTimeoutSeconds}`,
    nonce: createNonce(),
  };

  const typedData = buildTypedData({ authorization, paymentRequirements });
  const digest = hashTypedData(typedData);
  const derSignature = await signWithKms(digest);
  const { r, s } = decodeDerSignature(derSignature);

  const vCandidates = [27, 28];
  let signature;
  for (const v of vCandidates) {
    const candidate = rsvToSignature({ r, s, v });
    const recovered = await recoverAddress({
      hash: digest,
      signature: candidate,
    });
    if (recovered.toLowerCase() === PAYER_ADDRESS.toLowerCase()) {
      signature = candidate;
      break;
    }
  }

  if (!signature) {
    throw new Error("Failed to derive a valid signature");
  }

  const payload = {
    x402Version: x402Version || 1,
    scheme: paymentRequirements.scheme,
    network: paymentRequirements.network,
    payload: {
      signature,
      authorization,
    },
  };

  return Buffer.from(JSON.stringify(payload)).toString("base64");
}

function parseEventBody(event) {
  if (!event) {
    return {};
  }

  let body = event.body;
  if (event.isBase64Encoded && typeof body === "string") {
    body = Buffer.from(body, "base64").toString("utf-8");
  }

  if (typeof body === "string") {
    try {
      return JSON.parse(body);
    } catch (error) {
      return { _parseError: error.message, _rawBody: body };
    }
  }

  if (body && typeof body === "object") {
    return body;
  }

  if (typeof event === "object") {
    return event;
  }

  return {};
}

exports.handler = async event => {
  const body = parseEventBody(event);
  if (body._parseError) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Invalid JSON body", details: body._parseError }),
    };
  }

  const paymentRequirements =
    body.paymentRequirements || (event && event.paymentRequirements);
  const x402Version = body.x402Version || paymentRequirements?.x402Version;
  if (!paymentRequirements) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Missing paymentRequirements" }),
    };
  }

  try {
    const xPayment = await createPaymentHeader(paymentRequirements, x402Version);
    return {
      statusCode: 200,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ xPayment }),
    };
  } catch (error) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: error.message }),
    };
  }
};
