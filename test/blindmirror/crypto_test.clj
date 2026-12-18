(ns blindmirror.crypto-test
  (:require [clojure.test :refer [deftest is testing]]
            [blindmirror.crypto :as crypto]
            [blindmirror.util :as util])
  (:import (java.util Arrays)))

(def ^:private iters 10000)

(deftest envelope-wrap-and-unlock
  (let [vault-key (crypto/random-bytes 32)
        env (crypto/wrap-vault-key vault-key "correct horse battery staple" {:iterations iters})]
    (is (= 1 (:format env)))
    (is (= "AES-256-GCM" (:cipher env)))
    (is (= "PBKDF2WithHmacSHA256" (:kdf env)))
    (is (= iters (:iterations env)))
    (is (not (Arrays/equals vault-key (crypto/b64-decode (:wrapped-key env)))))
    (let [{unlocked :vault-key :keys [auth-key]} (crypto/unlock-keys "correct horse battery staple" env)]
      (is (Arrays/equals vault-key unlocked))
      (is (not (Arrays/equals vault-key ^bytes (crypto/b64-decode (:wrapped-key env))))
          "the server-visible wrapped key differs from the raw vault key")
      (is (crypto/auth-key-valid? env auth-key))
      (is (not (crypto/auth-key-valid? env (crypto/random-bytes 32)))))
    (testing "wrong password"
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid vault password"
                            (crypto/unlock-keys "wrong password" env))))
    (testing "two wraps of the same key use fresh salts and nonces"
      (let [env2 (crypto/wrap-vault-key vault-key "correct horse battery staple" {:iterations iters})]
        (is (not= (:salt env) (:salt env2)))
        (is (not= (:nonce env) (:nonce env2)))
        (is (not= (:wrapped-key env) (:wrapped-key env2)))
        (is (not= (:auth-verifier env) (:auth-verifier env2)))
        (is (Arrays/equals vault-key (:vault-key (crypto/unlock-keys "correct horse battery staple" env2))))))))

(deftest envelope-tampering-and-validation
  (let [vk (crypto/random-bytes 32)
        env (crypto/wrap-vault-key vk "pw" {:iterations iters})
        wrapped (crypto/b64-decode (:wrapped-key env))
        _ (aset-byte wrapped (dec (alength wrapped)) (byte (bit-xor (aget wrapped (dec (alength wrapped))) 1)))
        tampered (assoc env :wrapped-key (crypto/b64-encode wrapped))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid vault password"
                          (crypto/unlock-keys "pw" tampered))))
  (testing "unsafe iteration counts are rejected before running PBKDF2"
    (let [vk (crypto/random-bytes 32)
          env (crypto/wrap-vault-key vk "pw" {:iterations iters})]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid vault envelope"
                            (crypto/validate-envelope (assoc env :iterations 1))))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid vault envelope"
                            (crypto/validate-envelope (assoc env :iterations 999999999))))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid vault envelope"
                            (crypto/validate-envelope (assoc env :format 2))))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid vault envelope"
                            (crypto/validate-envelope (dissoc env :salt)))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Password must not be empty"
                          (crypto/wrap-vault-key (crypto/random-bytes 32) "" {:iterations iters})))))

(deftest authenticated-encryption
  (let [key (crypto/random-bytes 32)
        aad (crypto/utf8 "aad")]
    (doseq [plain [(byte-array 0) (crypto/utf8 "hello") (crypto/random-bytes 100000)]]
      (let [ct (crypto/encrypt key plain aad)]
        (is (Arrays/equals ^bytes plain ^bytes (crypto/decrypt key ct aad)))
        (is (not (Arrays/equals ^bytes ct ^bytes (crypto/encrypt key plain aad))) "fresh nonce per encryption")))
    (testing "ciphertext tampering is detected"
      (let [ct (crypto/encrypt key (crypto/utf8 "secret message") aad)]
        (aset-byte ct (dec (alength ct)) (byte (bit-xor (aget ct (dec (alength ct))) 1)))
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"failed authentication"
                              (crypto/decrypt key ct aad)))))
    (testing "associated data binds ciphertext to its purpose"
      (let [ct (crypto/encrypt key (crypto/utf8 "secret") aad)]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"failed authentication"
                              (crypto/decrypt key ct (crypto/utf8 "other"))))))
    (testing "truncated and malformed ciphertext is rejected"
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"truncated"
                            (crypto/decrypt key (byte-array 4) aad)))
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Unrecognised"
                            (crypto/decrypt key (byte-array 64) aad))))))

(deftest blobs-and-manifests-are-context-bound
  (let [key (crypto/random-bytes 32)
        plain (crypto/utf8 "file content")
        ct (crypto/encrypt-blob key "blob-1" plain)]
    (is (Arrays/equals ^bytes plain ^bytes (crypto/decrypt-blob key "blob-1" ct)))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"failed authentication"
                          (crypto/decrypt-blob key "blob-2" ct))))
  (let [key (crypto/random-bytes 32)
        manifest {:format 1 :vault-id "v" :entries {"a.txt" {:deleted false}}}
        ct (crypto/encrypt-manifest key 7 manifest)]
    (is (= manifest (crypto/decrypt-manifest key 7 ct)))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"failed authentication"
                          (crypto/decrypt-manifest key 8 ct)))))

(deftest hashing-and-path-helpers
  (is (= "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
         (util/sha256-hex-bytes (crypto/utf8 "hello"))))
  (is (= (util/sha256-hex-bytes (crypto/utf8 "hello"))
         (crypto/sha256-hex (crypto/utf8 "hello"))))
  (doseq [good ["a" "a/b.txt" "dir with space/üñïçødé.md" ".hidden" "a/.blindmirror/nested" "a..b"]]
    (is (util/rel-path? good) good))
  (doseq [bad [nil "" "/abs" "a/" "a//b" "./a" "../a" "a/../b" "a/./b" ".blindmirror" ".blindmirror/state.edn" "a\\b" "a\u0000b"]]
    (is (not (util/rel-path? bad)) (pr-str bad))))
