(ns blindmirror.crypto
  "Cryptographic primitives for blindmirror.

  The vault has one random 256-bit data-encryption key.  That key is wrapped
  with a key derived from the vault password (PBKDF2-HMAC-SHA256) and the
  wrapped key is the only key material the server stores.  A second slice of
  the PBKDF2 output is used as the authentication secret for the HTTP API.

  All encryption uses AES-256-GCM with a fresh random 96-bit nonce and
  associated data that binds ciphertext to its purpose (and to a blob id,
  manifest version or the key envelope)."
  (:require [clojure.edn :as edn])
  (:import (java.nio.charset StandardCharsets)
           (java.security MessageDigest SecureRandom)
           (java.util Arrays Base64)
           (javax.crypto Cipher SecretKeyFactory)
           (javax.crypto.spec GCMParameterSpec PBEKeySpec SecretKeySpec)))

(set! *warn-on-reflection* true)

(def envelope-format 1)
(def cipher-name "AES-256-GCM")
(def kdf-name "PBKDF2WithHmacSHA256")
(def default-kdf-iterations 600000)
(def min-kdf-iterations 10000)
(def max-kdf-iterations 10000000)
(def ^:private gcm-tag-bits 128)
(def ^:private nonce-bytes 12)
(def ^:private key-bytes 32)
(def ^:private salt-bytes 16)
(def ^:private magic (.getBytes "VS1" StandardCharsets/US_ASCII))
(def ^:private key-aad (.getBytes "blindmirror:key-envelope:v1" StandardCharsets/US_ASCII))
(def ^:private rng (SecureRandom.))

(defn random-bytes
  "Return `n` cryptographically random bytes."
  ^bytes [^long n]
  (let [b (byte-array n)]
    (.nextBytes ^SecureRandom rng b)
    b))

(defn b64-encode
  ^String [^bytes b]
  (.encodeToString (Base64/getEncoder) b))

(defn b64-decode
  "Decode standard base64. Throws IllegalArgumentException on bad input."
  ^bytes [^String s]
  (when-not (string? s)
    (throw (IllegalArgumentException. "base64 value must be a string")))
  (.decode (Base64/getDecoder) s))

(defn utf8
  ^bytes [^String s]
  (.getBytes s StandardCharsets/UTF_8))

(defn bytes->hex
  ^String [^bytes b]
  (apply str (map #(format "%02x" (bit-and (int %) 0xff)) b)))

(defn sha256
  ^bytes [^bytes b]
  (.digest (MessageDigest/getInstance "SHA-256") b))

(defn sha256-hex
  ^String [^bytes b]
  (bytes->hex (sha256 b)))

(defn- hmac-sha256
  ^bytes [^bytes key ^bytes data]
  (let [mac (javax.crypto.Mac/getInstance "HmacSHA256")]
    (.init mac (SecretKeySpec. key "HmacSHA256"))
    (.doFinal mac data)))

(defn password->keys
  "Derive the wrapping key and API authentication key from `password` and the
  envelope's KDF parameters.  Returns {:wrap-key bytes :auth-key bytes}."
  [^String password {:keys [salt iterations] :as envelope}]
  (when-not (and (string? password) (seq password))
    (throw (ex-info "Password must not be empty." {:type :invalid-input})))
  (let [salt-b (b64-decode salt)
        iters (long iterations)]
    (when-not (and (integer? iterations)
                   (<= min-kdf-iterations iters max-kdf-iterations))
      (throw (ex-info "Unsupported or unsafe KDF iteration count in envelope."
                      {:type :invalid-envelope :iterations iterations})))
    (when (< (alength salt-b) salt-bytes)
      (throw (ex-info "Vault salt is too short." {:type :invalid-envelope})))
    (let [spec (PBEKeySpec. (.toCharArray password) salt-b (int iters) 512)
          factory (SecretKeyFactory/getInstance kdf-name)
          ^bytes raw (try
                       (.getEncoded (.generateSecret factory spec))
                       (finally
                         (.clearPassword spec)))
          wrapped (Arrays/copyOfRange raw (int 0) (int key-bytes))
          auth (Arrays/copyOfRange raw (int key-bytes) (int 64))]
      (Arrays/fill raw (byte 0))
      (when-not (= 64 (alength raw))
        (throw (ex-info "Unexpected PBKDF2 output length." {:type :crypto-error})))
      {:wrap-key wrapped :auth-key auth})))

(defn- aes-gcm-encrypt
  ^bytes [^bytes key ^bytes nonce ^bytes plaintext ^bytes aad]
  (let [cipher (Cipher/getInstance "AES/GCM/NoPadding")]
    (.init cipher Cipher/ENCRYPT_MODE (SecretKeySpec. key "AES") (GCMParameterSpec. gcm-tag-bits nonce))
    (.updateAAD cipher aad)
    (.doFinal cipher plaintext)))

(defn- aes-gcm-decrypt
  ^bytes [^bytes key ^bytes nonce ^bytes ciphertext ^bytes aad]
  (let [cipher (Cipher/getInstance "AES/GCM/NoPadding")]
    (.init cipher Cipher/DECRYPT_MODE (SecretKeySpec. key "AES") (GCMParameterSpec. gcm-tag-bits nonce))
    (.updateAAD cipher aad)
    (.doFinal cipher ciphertext)))

(defn encrypt
  "Encrypt `plaintext` with a fresh nonce.  Output layout:
  magic \"VS1\" (3 bytes) || nonce (12 bytes) || ciphertext || GCM tag (16 bytes)."
  ^bytes [^bytes key ^bytes plaintext ^bytes aad]
  (let [^bytes magic magic
        nonce (random-bytes nonce-bytes)
        ^bytes ct (aes-gcm-encrypt key nonce plaintext aad)
        out (byte-array (+ (alength magic) nonce-bytes (alength ct)))]
    (System/arraycopy magic 0 out 0 (alength magic))
    (System/arraycopy nonce 0 out (alength magic) (int nonce-bytes))
    (System/arraycopy ct 0 out (+ (alength magic) (int nonce-bytes)) (alength ct))
    out))

(defn decrypt
  "Decrypt output produced by `encrypt`.  Throws ex-info {:type :decryption-failed}
  if the data is malformed, tampered with, or encrypted under another key/AAD."
  ^bytes [^bytes key ^bytes input ^bytes aad]
  (let [^bytes magic magic
        magic-len (alength magic)
        header (+ magic-len nonce-bytes)
        min-len (+ header 16)]
    (when (or (nil? input) (< (alength ^bytes input) min-len))
      (throw (ex-info "Ciphertext is truncated." {:type :decryption-failed})))
    (when-not (Arrays/equals (Arrays/copyOfRange ^bytes input (int 0) (int magic-len)) magic)
      (throw (ex-info "Unrecognised ciphertext format." {:type :decryption-failed})))
    (let [nonce (Arrays/copyOfRange ^bytes input (int magic-len) (int header))
          ct (Arrays/copyOfRange ^bytes input (int header) (alength ^bytes input))]
      (try
        (aes-gcm-decrypt key nonce ct aad)
        (catch javax.crypto.AEADBadTagException _
          (throw (ex-info "Ciphertext failed authentication." {:type :decryption-failed})))
        (catch java.security.GeneralSecurityException e
          (throw (ex-info "Ciphertext could not be decrypted." {:type :decryption-failed} e)))))))

(defn blob-aad
  ^bytes [blob-id]
  (utf8 (str "blindmirror:blob:v1:" blob-id)))

(defn manifest-aad
  ^bytes [version]
  (utf8 (str "blindmirror:manifest:v1:" version)))

(defn encrypt-blob
  ^bytes [^bytes vault-key blob-id ^bytes plaintext]
  (encrypt vault-key plaintext (blob-aad blob-id)))

(defn decrypt-blob
  ^bytes [^bytes vault-key blob-id ^bytes ciphertext]
  (decrypt vault-key ciphertext (blob-aad blob-id)))

(defn encrypt-manifest
  "Encrypt an EDN manifest for a specific server-side manifest `version`."
  ^bytes [^bytes vault-key version manifest]
  (encrypt vault-key (utf8 (pr-str manifest)) (manifest-aad version)))

(defn decrypt-manifest
  "Decrypt and read an EDN manifest bound to `version`."
  [^bytes vault-key version ^bytes ciphertext]
  (let [plain (decrypt vault-key ciphertext (manifest-aad version))]
    (try
      (edn/read-string (String. ^bytes plain StandardCharsets/UTF_8))
      (catch Exception e
        (throw (ex-info "Decrypted manifest is not valid EDN." {:type :invalid-manifest} e))))))

(defn wrap-vault-key
  "Wrap `vault-key` with a key derived from `password`.  Returns an envelope map
  suitable for storing on the server."
  [^bytes vault-key ^String password {:keys [iterations] :or {iterations default-kdf-iterations}}]
  (when-not (= key-bytes (alength ^bytes vault-key))
    (throw (ex-info "Vault key must be 32 bytes." {:type :invalid-input})))
  (let [salt (random-bytes salt-bytes)
        nonce (random-bytes nonce-bytes)
        env-base {:format envelope-format
                  :cipher cipher-name
                  :kdf kdf-name
                  :iterations (long iterations)
                  :salt (b64-encode salt)}
        {:keys [wrap-key auth-key]} (password->keys password env-base)
        wrapped (aes-gcm-encrypt ^bytes wrap-key ^bytes nonce ^bytes vault-key ^bytes key-aad)]
    (assoc env-base
           :nonce (b64-encode nonce)
           :wrapped-key (b64-encode wrapped)
           :auth-verifier (b64-encode (sha256 ^bytes auth-key)))))

(defn validate-envelope
  "Validate the shape and KDF bounds of an envelope.  Returns the envelope or
  throws ex-info {:type :invalid-envelope}."
  [envelope]
  (let [bad #(throw (ex-info "Invalid vault envelope." {:type :invalid-envelope :reason %}))]
    (when-not (map? envelope) (bad :not-a-map))
    (when-not (= envelope-format (:format envelope)) (bad :format))
    (when-not (= cipher-name (:cipher envelope)) (bad :cipher))
    (when-not (= kdf-name (:kdf envelope)) (bad :kdf))
    (when-not (and (integer? (:iterations envelope))
                   (<= min-kdf-iterations (long (:iterations envelope)) max-kdf-iterations))
      (bad :iterations))
    (doseq [[k n] [[:salt nil] [:nonce nonce-bytes] [:wrapped-key 48] [:auth-verifier 32]]]
      (let [v (get envelope k)
            b (try (b64-decode v) (catch Exception _ nil))]
        (when-not (bytes? b) (bad k))
        (when (< (alength ^bytes b) (or n 1)) (bad k))))
    envelope))

(defn unlock-keys
  "Derive keys from `password` and unwrap the vault key.  Returns
  {:vault-key bytes :auth-key bytes}.  Throws ex-info {:type :invalid-password}
  when the password does not match."
  [^String password envelope]
  (validate-envelope envelope)
  (let [{:keys [wrap-key auth-key]} (password->keys password envelope)
        expected (b64-decode (:auth-verifier envelope))
        actual (sha256 ^bytes auth-key)]
    (when-not (MessageDigest/isEqual ^bytes expected ^bytes actual)
      (throw (ex-info "Invalid vault password." {:type :invalid-password})))
    (let [nonce (b64-decode (:nonce envelope))
          wrapped (b64-decode (:wrapped-key envelope))
          vault-key (try
                      (aes-gcm-decrypt ^bytes wrap-key ^bytes nonce ^bytes wrapped ^bytes key-aad)
                      (catch java.security.GeneralSecurityException _
                        (throw (ex-info "Invalid vault password." {:type :invalid-password}))))]
      (when-not (= key-bytes (alength ^bytes vault-key))
        (throw (ex-info "Unwrapped vault key has the wrong length." {:type :invalid-envelope})))
      {:vault-key vault-key :auth-key auth-key})))

(defn auth-key-matches-verifier?
  "Constant-time check of an API authentication key against a decoded
  32-byte auth verifier.  The server caches the decoded verifier so polling
  does not need to re-read and parse the envelope on every request."
  [^bytes expected ^bytes auth-key]
  (try
    (and (bytes? expected)
         (bytes? auth-key)
         (= 32 (alength expected))
         (MessageDigest/isEqual expected (sha256 auth-key)))
    (catch Exception _ false)))

(defn auth-key-valid?
  "Constant-time check of an API authentication key against an envelope."
  [envelope ^bytes auth-key]
  (try
    (auth-key-matches-verifier? (b64-decode (:auth-verifier envelope)) auth-key)
    (catch Exception _ false)))

(defn auth-verifier
  "Return the hex SHA-256 verifier for an auth key (handy for tests)."
  [^bytes auth-key]
  (sha256-hex ^bytes auth-key))
