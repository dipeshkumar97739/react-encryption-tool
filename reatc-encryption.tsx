import { ReactNode, useMemo, useState } from "react";
import CryptoJS from "crypto-js";
import bcrypt from "bcryptjs";

type SectionId =
  | "aes"
  | "hash"
  | "bcrypt"
  | "encode"
  | "jwt"
  | "headers"
  | "random"
  | "letters";
type AesMode = "passphrase" | "cbc";
type HashAlgo = "MD5" | "SHA1" | "SHA256" | "SHA512" | "HMAC-SHA256";
type EncodeKind = "Base64" | "Base64url" | "Hex" | "URL";

const SECTIONS: { id: SectionId; label: string }[] = [
  { id: "aes", label: "AES" },
  { id: "hash", label: "Hashes" },
  { id: "bcrypt", label: "Bcrypt" },
  { id: "encode", label: "Encode" },
  { id: "jwt", label: "JWT" },
  { id: "headers", label: "Service headers" },
  { id: "random", label: "Generators" },
  { id: "letters", label: "Letter picks" },
];

const HEX64 = /^[0-9a-fA-F]{64}$/;
const HEX32 = /^[0-9a-fA-F]{32}$/;

const randomHex = (byteLength: number): string => {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
};

const randomIndex = (maxExclusive: number): number => {
  if (maxExclusive <= 1) return 0;
  const max = 0x100000000;
  const limit = max - (max % maxExclusive);
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % maxExclusive;
};

const randomSecret = (length = 32): string => {
  const chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  return Array.from({ length }, () => chars[randomIndex(chars.length)]).join(
    "",
  );
};

const randomPassword = (
  length: number,
  opts: { lower: boolean; upper: boolean; digit: boolean; symbol: boolean },
): string => {
  const groups = [
    opts.lower ? "abcdefghijklmnopqrstuvwxyz" : "",
    opts.upper ? "ABCDEFGHIJKLMNOPQRSTUVWXYZ" : "",
    opts.digit ? "0123456789" : "",
    opts.symbol ? "!@#$%^&*-_=+" : "",
  ].filter(Boolean);
  if (!groups.length || length < 1) return "";
  const all = groups.join("");
  const requiredCount = Math.min(groups.length, length);
  const chars = groups
    .slice(0, requiredCount)
    .map((group) => group[randomIndex(group.length)]);
  while (chars.length < length) {
    chars.push(all[randomIndex(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
};

const lettersOnly = (sentence: string): string => sentence.replace(/\s+/g, "");

const randomLettersFromAnyIndex = (letters: string, length: number): string => {
  if (length < 1 || letters.length < length) return "";
  const indices = Array.from({ length: letters.length }, (_, i) => i);
  for (let i = indices.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1);
    [indices[i], indices[j]] = [indices[j], indices[i]];
  }
  return indices
    .slice(0, length)
    .map((index) => letters[index])
    .join("");
};

const utf8ToBase64 = (text: string): string =>
  CryptoJS.enc.Base64.stringify(CryptoJS.enc.Utf8.parse(text));

const base64ToUtf8 = (value: string): string =>
  CryptoJS.enc.Base64.parse(value).toString(CryptoJS.enc.Utf8);

const toBase64Url = (text: string): string =>
  utf8ToBase64(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const fromBase64Url = (value: string): string => {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return base64ToUtf8(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
};

const encryptPassphrase = (text: string, key: string): string => {
  try {
    return CryptoJS.AES.encrypt(text, key).toString();
  } catch {
    return "Encryption failed";
  }
};

const decryptPassphrase = (encrypted: string, key: string): string => {
  try {
    const decrypted = CryptoJS.AES.decrypt(encrypted, key).toString(
      CryptoJS.enc.Utf8,
    );
    return decrypted.length > 0
      ? decrypted
      : "Decryption failed. Check the passphrase and ciphertext.";
  } catch {
    return "Decryption failed. Check the passphrase and ciphertext.";
  }
};

const encryptCbc = (text: string, keyHex: string, ivHex: string): string => {
  if (!HEX64.test(keyHex)) return "Key must be 64 hex characters (32 bytes).";
  if (!HEX32.test(ivHex)) return "IV must be 32 hex characters (16 bytes).";
  try {
    const encrypted = CryptoJS.AES.encrypt(
      text,
      CryptoJS.enc.Hex.parse(keyHex),
      {
        iv: CryptoJS.enc.Hex.parse(ivHex),
        mode: CryptoJS.mode.CBC,
        padding: CryptoJS.pad.Pkcs7,
      },
    );
    return CryptoJS.enc.Base64.stringify(encrypted.ciphertext);
  } catch {
    return "Encryption failed";
  }
};

const decryptCbc = (
  cipherB64: string,
  keyHex: string,
  ivHex: string,
): string => {
  if (!HEX64.test(keyHex)) return "Key must be 64 hex characters (32 bytes).";
  if (!HEX32.test(ivHex)) return "IV must be 32 hex characters (16 bytes).";
  try {
    const params = CryptoJS.lib.CipherParams.create({
      ciphertext: CryptoJS.enc.Base64.parse(cipherB64),
    });
    const decrypted = CryptoJS.AES.decrypt(
      params,
      CryptoJS.enc.Hex.parse(keyHex),
      {
        iv: CryptoJS.enc.Hex.parse(ivHex),
        mode: CryptoJS.mode.CBC,
        padding: CryptoJS.pad.Pkcs7,
      },
    ).toString(CryptoJS.enc.Utf8);
    return decrypted.length > 0
      ? decrypted
      : "Decryption failed. Check the key, IV, and ciphertext.";
  } catch {
    return "Decryption failed. Check the key, IV, and ciphertext.";
  }
};

const digest = (
  algo: HashAlgo,
  text: string,
  hmacKey: string,
): { hex: string; base64: string } | string => {
  try {
    const value =
      algo === "HMAC-SHA256"
        ? CryptoJS.HmacSHA256(text, hmacKey)
        : CryptoJS[algo](text);
    return {
      hex: value.toString(CryptoJS.enc.Hex),
      base64: value.toString(CryptoJS.enc.Base64),
    };
  } catch {
    return "Hash failed";
  }
};

const transformEncoding = (
  kind: EncodeKind,
  mode: "encode" | "decode",
  value: string,
): string => {
  try {
    if (kind === "Base64")
      return mode === "encode" ? utf8ToBase64(value) : base64ToUtf8(value);
    if (kind === "Base64url")
      return mode === "encode" ? toBase64Url(value) : fromBase64Url(value);
    if (kind === "Hex") {
      return mode === "encode"
        ? CryptoJS.enc.Hex.stringify(CryptoJS.enc.Utf8.parse(value))
        : CryptoJS.enc.Hex.parse(value).toString(CryptoJS.enc.Utf8);
    }
    return mode === "encode"
      ? encodeURIComponent(value)
      : decodeURIComponent(value);
  } catch {
    return mode === "encode"
      ? "Encode failed"
      : "Decode failed. Check the input format.";
  }
};

const decodeJwtPart = (part: string): unknown => {
  const json = fromBase64Url(part);
  return JSON.parse(json);
};

const formatJwtClaims = (payload: unknown): string => {
  const pretty = JSON.stringify(payload, null, 2);
  if (!payload || typeof payload !== "object") return pretty;
  const claims = payload as Record<string, unknown>;
  const extra: string[] = [];
  if (typeof claims.exp === "number")
    extra.push(`exp: ${new Date(claims.exp * 1000).toISOString()}`);
  if (typeof claims.iat === "number")
    extra.push(`iat: ${new Date(claims.iat * 1000).toISOString()}`);
  if (typeof claims.nbf === "number")
    extra.push(`nbf: ${new Date(claims.nbf * 1000).toISOString()}`);
  return extra.length ? `${pretty}\n\n${extra.join("\n")}` : pretty;
};

const looksLikeCipher = (value: string): boolean =>
  /^[A-Za-z0-9+/_=-]+$/.test(value) && !value.includes(" ");

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span className="label">{label}</span>
      {children}
    </label>
  );
}

function Output({
  text,
  empty = "Result appears here",
  tone,
}: {
  text: string;
  empty?: string;
  tone?: "ok" | "bad";
}) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    if (!text) return;
    await navigator.clipboard.writeText(text);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className="output-wrap">
      <pre className={tone ? `output ${tone}` : "output"}>
        <code>{text || empty}</code>
      </pre>
      <button
        type="button"
        className="btn btn-copy"
        onClick={copy}
        disabled={!text}
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

function AesPanel() {
  const [mode, setMode] = useState<AesMode>("passphrase");
  const [plain, setPlain] = useState("");
  const [secret, setSecret] = useState("");
  const [keyHex, setKeyHex] = useState("");
  const [ivHex, setIvHex] = useState("");
  const [cipherIn, setCipherIn] = useState("");
  const [decryptSecret, setDecryptSecret] = useState("");
  const [decryptKeyHex, setDecryptKeyHex] = useState("");
  const [decryptIvHex, setDecryptIvHex] = useState("");
  const [showSecrets, setShowSecrets] = useState(false);

  const encrypted = useMemo(() => {
    if (!plain) return "";
    if (mode === "passphrase")
      return secret ? encryptPassphrase(plain, secret) : "";
    if (!keyHex && !ivHex) return "";
    return encryptCbc(plain, keyHex, ivHex);
  }, [mode, plain, secret, keyHex, ivHex]);

  const decrypted = useMemo(() => {
    if (!cipherIn) return "";
    if (mode === "passphrase")
      return decryptSecret ? decryptPassphrase(cipherIn, decryptSecret) : "";
    if (!decryptKeyHex && !decryptIvHex) return "";
    return decryptCbc(cipherIn, decryptKeyHex, decryptIvHex);
  }, [mode, cipherIn, decryptSecret, decryptKeyHex, decryptIvHex]);

  const secretType = showSecrets ? "text" : "password";

  return (
    <div className="card">
      <h2>AES encrypt / decrypt</h2>
      <p className="hint">
        Passphrase mode matches CryptoJS OpenSSL output. Key + IV mode is
        AES-256-CBC with a 64-character hex key and a 32-character hex IV, the
        same sizes as <code>ENCRYPTION_KEY</code> and <code>ENCRYPTION_IV</code>
        .
      </p>
      <div className="btn-row">
        <button
          type="button"
          className={mode === "passphrase" ? "btn" : "btn btn-secondary"}
          onClick={() => setMode("passphrase")}
        >
          Passphrase
        </button>
        <button
          type="button"
          className={mode === "cbc" ? "btn" : "btn btn-secondary"}
          onClick={() => setMode("cbc")}
        >
          Key + IV
        </button>
        <label className="check">
          <input
            type="checkbox"
            checked={showSecrets}
            onChange={(e) => setShowSecrets(e.target.checked)}
          />
          Show secrets
        </label>
      </div>

      <h2>Encrypt</h2>
      <div className="form-group">
        <Field label="Text">
          <textarea
            value={plain}
            onChange={(e) => setPlain(e.target.value)}
            placeholder="Text to encrypt"
          />
        </Field>
        {mode === "passphrase" ? (
          <Field label="Passphrase">
            <input
              type={secretType}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Encryption passphrase"
            />
          </Field>
        ) : (
          <>
            <Field label="Key (64 hex chars)">
              <input
                value={keyHex}
                onChange={(e) => setKeyHex(e.target.value.trim())}
                placeholder="32-byte hex key"
                spellCheck={false}
              />
            </Field>
            <Field label="IV (32 hex chars)">
              <input
                value={ivHex}
                onChange={(e) => setIvHex(e.target.value.trim())}
                placeholder="16-byte hex IV"
                spellCheck={false}
              />
            </Field>
          </>
        )}
      </div>
      {mode === "cbc" && (
        <div className="btn-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              setKeyHex(randomHex(32));
              setIvHex(randomHex(16));
            }}
          >
            Generate key and IV
          </button>
        </div>
      )}
      <Output text={encrypted} />
      <div className="btn-row btn-row-tight">
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!looksLikeCipher(encrypted)}
          onClick={() => {
            setCipherIn(encrypted);
            if (mode === "passphrase") setDecryptSecret(secret);
            else {
              setDecryptKeyHex(keyHex);
              setDecryptIvHex(ivHex);
            }
          }}
        >
          Use this ciphertext below
        </button>
      </div>

      <h2>Decrypt</h2>
      <div className="form-group">
        <Field label="Ciphertext">
          <textarea
            value={cipherIn}
            onChange={(e) => setCipherIn(e.target.value.trim())}
            placeholder="Encrypted string"
            spellCheck={false}
          />
        </Field>
        {mode === "passphrase" ? (
          <Field label="Passphrase">
            <input
              type={secretType}
              value={decryptSecret}
              onChange={(e) => setDecryptSecret(e.target.value)}
              placeholder="Decryption passphrase"
            />
          </Field>
        ) : (
          <>
            <Field label="Key (64 hex chars)">
              <input
                value={decryptKeyHex}
                onChange={(e) => setDecryptKeyHex(e.target.value.trim())}
                placeholder="32-byte hex key"
                spellCheck={false}
              />
            </Field>
            <Field label="IV (32 hex chars)">
              <input
                value={decryptIvHex}
                onChange={(e) => setDecryptIvHex(e.target.value.trim())}
                placeholder="16-byte hex IV"
                spellCheck={false}
              />
            </Field>
          </>
        )}
      </div>
      <Output text={decrypted} />
    </div>
  );
}

function HashPanel() {
  const [algo, setAlgo] = useState<HashAlgo>("SHA256");
  const [text, setText] = useState("");
  const [hmacKey, setHmacKey] = useState("");

  const result = useMemo(() => {
    if (!text) return null;
    if (algo === "HMAC-SHA256" && !hmacKey) return null;
    const value = digest(algo, text, hmacKey);
    return typeof value === "string" ? value : value;
  }, [algo, text, hmacKey]);

  const failed = typeof result === "string";

  return (
    <div className="card">
      <h2>Message digests</h2>
      <p className="hint">
        MD5, SHA-1, SHA-256, SHA-512, and HMAC-SHA256. Output is shown as hex
        and Base64.
      </p>
      <div className="form-group">
        <Field label="Algorithm">
          <select
            value={algo}
            onChange={(e) => setAlgo(e.target.value as HashAlgo)}
          >
            <option>MD5</option>
            <option>SHA1</option>
            <option>SHA256</option>
            <option>SHA512</option>
            <option>HMAC-SHA256</option>
          </select>
        </Field>
        {algo === "HMAC-SHA256" && (
          <Field label="HMAC key">
            <input
              value={hmacKey}
              onChange={(e) => setHmacKey(e.target.value)}
              placeholder="Shared secret"
            />
          </Field>
        )}
        <Field label="Text">
          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Text to hash"
          />
        </Field>
      </div>
      <span className="label">Hex</span>
      <Output
        text={failed ? result : (result?.hex ?? "")}
        empty={failed ? result : "Hash appears here"}
      />
      <span className="label">Base64</span>
      <Output text={failed ? "" : (result?.base64 ?? "")} />
    </div>
  );
}

function BcryptPanel() {
  const [plain, setPlain] = useState("");
  const [rounds, setRounds] = useState("10");
  const [hash, setHash] = useState("");
  const [status, setStatus] = useState("");
  const [comparePlain, setComparePlain] = useState("");
  const [compareHash, setCompareHash] = useState("");
  const [compareResult, setCompareResult] = useState("");

  const runHash = () => {
    const cost = Number.parseInt(rounds, 10);
    if (!plain) {
      setHash("");
      setStatus("Enter text to hash.");
      return;
    }
    if (!Number.isFinite(cost) || cost < 4 || cost > 12) {
      setStatus("Rounds must be from 4 to 12.");
      return;
    }
    setStatus("Hashing…");
    window.setTimeout(() => {
      try {
        setHash(bcrypt.hashSync(plain, cost));
        setStatus("");
      } catch {
        setHash("");
        setStatus("Hash failed");
      }
    }, 30);
  };

  const runCompare = () => {
    setStatus("Comparing…");
    window.setTimeout(() => {
      try {
        const ok = bcrypt.compareSync(comparePlain, compareHash);
        setCompareResult(ok ? "Match" : "No match");
        setStatus("");
      } catch {
        setCompareResult("No match");
        setStatus("");
      }
    }, 30);
  };

  return (
    <div className="card">
      <h2>Bcrypt</h2>
      <p className="hint">
        Hash runs when you click the button so typing stays responsive. This is
        the same hash used in <code>x-service-signature</code>.
      </p>
      <div className="form-group">
        <Field label="Plain text">
          <input
            value={plain}
            onChange={(e) => setPlain(e.target.value)}
            placeholder="Text to hash"
          />
        </Field>
        <Field label="Rounds (4–12)">
          <input
            value={rounds}
            onChange={(e) => setRounds(e.target.value)}
            inputMode="numeric"
          />
        </Field>
      </div>
      <div className="btn-row">
        <button
          type="button"
          className="btn"
          onClick={runHash}
          disabled={status === "Hashing…"}
        >
          Hash
        </button>
      </div>
      {status && <p className="hint">{status}</p>}
      <Output text={hash} />

      <h2>Compare</h2>
      <div className="form-group">
        <Field label="Plain text">
          <input
            value={comparePlain}
            onChange={(e) => setComparePlain(e.target.value)}
            placeholder="Plain text"
          />
        </Field>
        <Field label="Bcrypt hash">
          <textarea
            value={compareHash}
            onChange={(e) => setCompareHash(e.target.value.trim())}
            placeholder="$2a$… or $2b$…"
            spellCheck={false}
          />
        </Field>
      </div>
      <div className="btn-row">
        <button type="button" className="btn" onClick={runCompare}>
          Compare
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!hash}
          onClick={() => setCompareHash(hash)}
        >
          Use hash above
        </button>
      </div>
      <Output
        text={compareResult}
        tone={
          compareResult === "Match"
            ? "ok"
            : compareResult === "No match"
              ? "bad"
              : undefined
        }
      />
    </div>
  );
}

function EncodePanel() {
  const [kind, setKind] = useState<EncodeKind>("Base64");
  const [mode, setMode] = useState<"encode" | "decode">("encode");
  const [value, setValue] = useState("");
  const output = useMemo(
    () => (value ? transformEncoding(kind, mode, value) : ""),
    [kind, mode, value],
  );

  return (
    <div className="card">
      <h2>Encode / decode</h2>
      <p className="hint">
        Base64, Base64url, hex, and URL encoding for UTF-8 text.
      </p>
      <div className="form-group">
        <Field label="Format">
          <select
            value={kind}
            onChange={(e) => setKind(e.target.value as EncodeKind)}
          >
            <option>Base64</option>
            <option>Base64url</option>
            <option>Hex</option>
            <option>URL</option>
          </select>
        </Field>
        <Field label="Direction">
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value as "encode" | "decode")}
          >
            <option value="encode">Encode</option>
            <option value="decode">Decode</option>
          </select>
        </Field>
        <Field label="Input">
          <textarea
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Text or encoded value"
            spellCheck={false}
          />
        </Field>
      </div>
      <Output text={output} />
    </div>
  );
}

function JwtPanel() {
  const [token, setToken] = useState("");

  const decoded = useMemo(() => {
    const trimmed = token.trim();
    if (!trimmed) return null;
    const parts = trimmed.split(".");
    if (parts.length < 2) {
      return {
        ok: false as const,
        error: "A JWT has a header, payload, and signature separated by dots.",
      };
    }
    try {
      return {
        ok: true as const,
        header: JSON.stringify(decodeJwtPart(parts[0]), null, 2),
        payload: formatJwtClaims(decodeJwtPart(parts[1])),
        signature: parts[2]
          ? "Signature segment is present. This view does not verify it."
          : "No signature segment.",
      };
    } catch {
      return {
        ok: false as const,
        error:
          "Could not decode this token. Header and payload must be Base64url JSON.",
      };
    }
  }, [token]);

  return (
    <div className="card">
      <h2>JWT inspector</h2>
      <p className="hint">
        Reads the header and payload. The signature is not checked.
      </p>
      <Field label="Token">
        <textarea
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder="header.payload.signature"
          spellCheck={false}
        />
      </Field>
      {decoded && !decoded.ok ? (
        <Output text={decoded.error} tone="bad" />
      ) : (
        <>
          <span className="label">Header</span>
          <Output text={decoded?.header ?? ""} />
          <span className="label">Payload</span>
          <Output text={decoded?.payload ?? ""} />
          <span className="label">Signature</span>
          <Output text={decoded?.signature ?? ""} />
        </>
      )}
    </div>
  );
}

function HeadersPanel() {
  const [serviceName, setServiceName] = useState("spaceHub");
  const [serviceSignature, setServiceSignature] = useState("");
  const [internalKey, setInternalKey] = useState("");
  const [rounds, setRounds] = useState("10");
  const [status, setStatus] = useState("");
  const [built, setBuilt] = useState({
    timestamp: "",
    serviceHeader: "",
    internalHeader: "",
  });

  const build = () => {
    const cost = Number.parseInt(rounds, 10);
    if (!serviceName || !serviceSignature) {
      setStatus("Service name and service signature are required.");
      return;
    }
    if (!Number.isFinite(cost) || cost < 4 || cost > 12) {
      setStatus("Rounds must be from 4 to 12.");
      return;
    }
    setStatus("Building…");
    window.setTimeout(() => {
      const timestamp = new Date().toISOString();
      setBuilt({
        timestamp,
        serviceHeader: `${serviceName}:${bcrypt.hashSync(serviceSignature, cost)}`,
        internalHeader: internalKey
          ? CryptoJS.AES.encrypt(timestamp, internalKey).toString()
          : "",
      });
      setStatus(
        internalKey
          ? ""
          : "Internal signature was skipped because the internal key is empty.",
      );
    }, 30);
  };

  return (
    <div className="card">
      <h2>Service headers</h2>
      <p className="hint">
        Builds <code>x-service-signature</code> as{" "}
        <code>serviceName:bcrypt(signature)</code> and encrypts the current UTC
        timestamp with the internal key for the internal signature header.
      </p>
      <div className="form-group">
        <Field label="Service name">
          <input
            value={serviceName}
            onChange={(e) => setServiceName(e.target.value)}
            placeholder="spaceHub"
          />
        </Field>
        <Field label="Service signature">
          <input
            value={serviceSignature}
            onChange={(e) => setServiceSignature(e.target.value)}
            placeholder="SERVICE_SIGNATURE"
          />
        </Field>
        <Field label="Internal key">
          <input
            value={internalKey}
            onChange={(e) => setInternalKey(e.target.value)}
            placeholder="INTERNAL_COMMUNICATION_KEY"
          />
        </Field>
        <Field label="Bcrypt rounds (4–12)">
          <input
            value={rounds}
            onChange={(e) => setRounds(e.target.value)}
            inputMode="numeric"
          />
        </Field>
      </div>
      <div className="btn-row">
        <button
          type="button"
          className="btn"
          onClick={build}
          disabled={status === "Building…"}
        >
          Build headers
        </button>
      </div>
      {status && <p className="hint">{status}</p>}
      <span className="label">Timestamp that was encrypted</span>
      <Output text={built.timestamp} />
      <span className="label">x-service-signature</span>
      <Output text={built.serviceHeader} />
      <span className="label">Internal signature</span>
      <Output
        text={built.internalHeader}
        empty="Add an internal key to generate this header"
      />
    </div>
  );
}

function RandomPanel() {
  const [uuid, setUuid] = useState("");
  const [hex32, setHex32] = useState("");
  const [hex64, setHex64] = useState("");
  const [secret, setSecret] = useState("");
  const [password, setPassword] = useState("");
  const [length, setLength] = useState("24");
  const [opts, setOpts] = useState({
    lower: true,
    upper: true,
    digit: true,
    symbol: true,
  });

  const makePassword = () => {
    const size = Number.parseInt(length, 10);
    if (!Number.isFinite(size) || size < 4 || size > 128) {
      setPassword("Length must be from 4 to 128.");
      return;
    }
    const next = randomPassword(size, opts);
    setPassword(next || "Select at least one character set.");
  };

  return (
    <div className="card">
      <h2>Generators</h2>
      <p className="hint">
        Values for <code>ENCRYPTION_KEY</code>, <code>ENCRYPTION_IV</code>,{" "}
        <code>SERVICE_SIGNATURE</code>, and{" "}
        <code>INTERNAL_COMMUNICATION_KEY</code>.
      </p>
      <div className="btn-row">
        <button
          type="button"
          className="btn"
          onClick={() => {
            setUuid(crypto.randomUUID());
            setHex32(randomHex(16));
            setHex64(randomHex(32));
            setSecret(randomSecret());
            makePassword();
          }}
        >
          Generate all
        </button>
      </div>

      <div className="gen-block">
        <span className="label">UUID — ENCRYPTION_KEY</span>
        <div className="btn-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setUuid(crypto.randomUUID())}
          >
            Generate UUID
          </button>
        </div>
        <Output text={uuid} empty="Click Generate UUID" />
      </div>
      <div className="gen-block">
        <span className="label">32-character hex — ENCRYPTION_IV</span>
        <div className="btn-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setHex32(randomHex(16))}
          >
            Generate IV
          </button>
        </div>
        <Output text={hex32} empty="Click Generate IV" />
      </div>
      <div className="gen-block">
        <span className="label">64-character hex — ENCRYPTION_KEY</span>
        <div className="btn-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setHex64(randomHex(32))}
          >
            Generate hex key
          </button>
        </div>
        <Output text={hex64} empty="Click Generate hex key" />
      </div>
      <div className="gen-block">
        <span className="label">
          Random secret — SERVICE_SIGNATURE or INTERNAL_COMMUNICATION_KEY
        </span>
        <div className="btn-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setSecret(randomSecret())}
          >
            Generate secret
          </button>
        </div>
        <Output text={secret} empty="Click Generate secret" />
      </div>
      <div className="gen-block">
        <span className="label">Password</span>
        <div className="form-group">
          <Field label="Length">
            <input
              value={length}
              onChange={(e) => setLength(e.target.value)}
              inputMode="numeric"
            />
          </Field>
        </div>
        <div className="checks">
          {(
            [
              ["lower", "Lowercase"],
              ["upper", "Uppercase"],
              ["digit", "Numbers"],
              ["symbol", "Symbols"],
            ] as const
          ).map(([key, label]) => (
            <label key={key} className="check">
              <input
                type="checkbox"
                checked={opts[key]}
                onChange={(e) =>
                  setOpts((current) => ({
                    ...current,
                    [key]: e.target.checked,
                  }))
                }
              />
              {label}
            </label>
          ))}
        </div>
        <div className="btn-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={makePassword}
          >
            Generate password
          </button>
        </div>
        <Output text={password} empty="Click Generate password" />
      </div>
    </div>
  );
}

function LettersPanel() {
  const [sentence, setSentence] = useState("");
  const [length, setLength] = useState("8");
  const [pick, setPick] = useState("");
  const [samples, setSamples] = useState<string[]>([]);

  const update = (nextSentence: string, lengthRaw: string) => {
    const letters = lettersOnly(nextSentence);
    const size = Number.parseInt(lengthRaw, 10);
    const valid = Number.isFinite(size);
    setSentence(nextSentence);
    setLength(lengthRaw);
    setPick(valid ? randomLettersFromAnyIndex(letters, size) : "");
    setSamples(
      valid
        ? Array.from({ length: 8 }, () =>
            randomLettersFromAnyIndex(letters, size),
          ).filter(Boolean)
        : [],
    );
  };

  const available = lettersOnly(sentence).length;

  return (
    <div className="card">
      <h2>Random letters by length</h2>
      <p className="hint">
        Spaces are ignored. Letters are picked from any index, not in sentence
        order. From <code>love you</code> with length <code>3</code> you might
        get <code>ove</code>, <code>yol</code>, or <code>veu</code>.
      </p>
      <div className="form-group">
        <Field label="Sentence">
          <input
            value={sentence}
            onChange={(e) => update(e.target.value, length)}
            placeholder="e.g. love you"
          />
        </Field>
        <Field label="Length">
          <input
            type="number"
            min={1}
            value={length}
            onChange={(e) => update(sentence, e.target.value)}
          />
        </Field>
      </div>
      <div className="btn-row">
        <button
          type="button"
          className="btn"
          onClick={() => update(sentence, length)}
        >
          Pick random letters
        </button>
      </div>
      <span className="label">Random pick</span>
      <Output
        text={pick}
        empty={
          available
            ? "Length is longer than the available letters"
            : "Type a sentence"
        }
      />
      <span className="label">More random picks</span>
      <Output text={samples.join("\n")} empty="No picks yet" />
    </div>
  );
}

const PANELS: Record<SectionId, () => ReactNode> = {
  aes: AesPanel,
  hash: HashPanel,
  bcrypt: BcryptPanel,
  encode: EncodePanel,
  jwt: JwtPanel,
  headers: HeadersPanel,
  random: RandomPanel,
  letters: LettersPanel,
};

export default function App() {
  const [section, setSection] = useState<SectionId>("aes");
  const Panel = PANELS[section];

  return (
    <>
      <header className="page-head">
        <h1>Encryption tool</h1>
        <p className="hint">
          AES, hashes, bcrypt, encoding, JWT inspection, service headers, and
          secret generators.
        </p>
      </header>
      <nav className="tabs" aria-label="Tools">
        {SECTIONS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={item.id === section ? "tab active" : "tab"}
            onClick={() => setSection(item.id)}
          >
            {item.label}
          </button>
        ))}
      </nav>
      <Panel />
    </>
  );
}
