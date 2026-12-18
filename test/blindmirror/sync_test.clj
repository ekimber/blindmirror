(ns blindmirror.sync-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [blindmirror.core :as core]
            [blindmirror.remote :as remote]
            [blindmirror.server :as server]
            [blindmirror.sync :as sync]
            [blindmirror.util :as util])
  (:import (java.io File StringWriter)
           (java.nio.charset StandardCharsets)
           (java.nio.file FileVisitResult Files LinkOption OpenOption Path SimpleFileVisitor)
           (java.nio.file.attribute FileAttribute)))

(def ^:private pw "test vault password 42")
(def ^:private kdf-iters "10000")

(def ^:dynamic *ctx* nil)
(defn- url [] (:url *ctx*))
(defn- base-dir ^Path [] (:base *ctx*))

(defn- delete-tree! [^Path root]
  (when (Files/exists root (into-array LinkOption []))
    (Files/walkFileTree
     root
     (proxy [SimpleFileVisitor] []
       (visitFile [file _attrs]
         (Files/deleteIfExists file)
         FileVisitResult/CONTINUE)
       (postVisitDirectory [dir _exc]
         (Files/deleteIfExists dir)
         FileVisitResult/CONTINUE)))))

(use-fixtures :each
  (fn [test-fn]
    (let [base (Files/createTempDirectory "blindmirror-test-" (into-array FileAttribute []))
          server-dir (.resolve base "server")
          logs (atom [])
          srv (server/start-server {:data-dir (str server-dir) :port 0
                                    :log-level :info
                                    :log-fn #(swap! logs conj %)})]
      (try
        (binding [*ctx* {:base base
                         :server-dir server-dir
                         :server srv
                         :logs logs
                         :url (str "http://127.0.0.1:" (:port srv))}]
          (test-fn))
        (finally
          ((:stop srv))
          (delete-tree! base))))))

(defn- client-dir ^Path [name]
  (let [p (.resolve (base-dir) (str "client-" name))]
    (Files/createDirectories p (into-array FileAttribute []))
    p))

(defn- resolve-rel ^Path [^Path root rel]
  (reduce (fn [^Path acc seg] (.resolve acc ^String seg)) root (str/split rel #"/")))

(defn- cli [& args]
  (let [out (StringWriter.)
        err (StringWriter.)
        code (binding [*out* out *err* err]
               (core/run (vec args)))]
    {:code code :out (str out) :err (str err)}))

(defn- init! []
  (let [r (cli "init" "--server" (url) "--password" pw "--kdf-iterations" kdf-iters)]
    (is (= 0 (:code r)) (str "init failed: " (:err r) (:out r)))
    r))

(defn- sync! [^Path dir & extra]
  (let [r (apply cli "sync" "--server" (url) "--dir" (str dir) "--password" pw extra)]
    (is (= 0 (:code r)) (str "sync failed: " (:err r) (:out r)))
    r))

(defn- write! [^Path dir rel content]
  (let [p (resolve-rel dir rel)]
    (Files/createDirectories (.getParent p) (into-array FileAttribute []))
    (if (bytes? content)
      (Files/write p ^bytes content (into-array OpenOption []))
      (Files/write p (.getBytes (str content) StandardCharsets/UTF_8) (into-array OpenOption [])))
    p))

(defn- read-str [^Path dir rel]
  (String. (Files/readAllBytes (resolve-rel dir rel)) StandardCharsets/UTF_8))

(defn- exists? [^Path dir rel]
  (Files/exists (resolve-rel dir rel) (into-array LinkOption [])))

(defn- delete! [^Path dir rel]
  (Files/deleteIfExists (resolve-rel dir rel)))

(defn- tree
  "Snapshot of a client directory as {relative-path [bytes...]}, excluding the
  reserved .blindmirror directory.  Vectors compare by value."
  [^Path dir]
  (let [result (atom {})
        root-str (str dir)]
    (when (Files/exists dir (into-array LinkOption []))
      (Files/walkFileTree
       dir
       (proxy [SimpleFileVisitor] []
         (preVisitDirectory [d _attrs]
           (if (= ".blindmirror" (str (.getFileName ^Path d)))
             FileVisitResult/SKIP_SUBTREE
             FileVisitResult/CONTINUE))
         (visitFile [f _attrs]
           (let [rel (str/replace (subs (str f) (inc (count root-str))) (str File/separator) "/")]
             (swap! result assoc rel (vec (Files/readAllBytes f))))
           FileVisitResult/CONTINUE))))
    @result))

(defn- conflict-files [^Path dir]
  (->> (keys (tree dir))
       (filter #(str/includes? % " (conflict from "))
       (sort)
       vec))

(defn- file-contains? [^File f ^String needle]
  (let [s (String. (Files/readAllBytes (.toPath f)) StandardCharsets/ISO_8859_1)]
    (str/includes? s needle)))

(defn- server-has-text? [^String text]
  (let [files (filter #(.isFile ^File %) (file-seq (.toFile ^Path (:server-dir *ctx*))))]
    (boolean (some #(file-contains? % text) files))))

(defn- sync-summary [result]
  (:out result))

(defn- wait-until [pred timeout-ms]
  (let [deadline (+ (System/currentTimeMillis) (long timeout-ms))]
    (loop []
      (cond
        (pred) true
        (>= (System/currentTimeMillis) deadline) false
        :else (do (Thread/sleep 100) (recur))))))

;; ---------------------------------------------------------------------------
;; Tests
;; ---------------------------------------------------------------------------

(deftest roundtrip-binary-unicode-nested-and-deletions
  (init!)
  (let [a (client-dir "a")
        b (client-dir "b")
        binary (byte-array (map unchecked-byte (range 256)))
        large (byte-array (map #(unchecked-byte (mod (* % 31) 256)) (range 200000)))]
    (write! a "hello.txt" "hello world\n")
    (write! a "sub/deep/nested.txt" "deeply nested\n")
    (write! a "café/笔记.txt" "unicode content ✓\n")
    (write! a ".hidden" "dotfile\n")
    (write! a "space name.txt" "spaces\n")
    (write! a "empty.bin" (byte-array 0))
    (write! a "all-bytes.bin" binary)
    (write! a "large.bin" large)
    (let [r (sync! a)]
      (is (str/includes? (:out r) "uploaded 8"))
      (is (str/includes? (:out r) "vault version 2")))
    (sync! b)
    (is (= (tree a) (tree b)) "client B receives exactly A's files")
    (is (= (vec (range 256)) (mapv #(bit-and (int %) 0xff) (get (tree b) "all-bytes.bin"))) "binary data intact")
    (is (= "unicode content ✓\n" (read-str b "café/笔记.txt")))
    (is (zero? (count (get (tree b) "empty.bin"))))

    (testing "modify, add, delete and rename propagate both ways"
      (write! b "hello.txt" "hello from B\n")
      (write! b "new/from-b.txt" "new in B\n")
      (delete! b "space name.txt")
      (delete! b "sub/deep/nested.txt")
      (let [r (sync! b)]
        (is (str/includes? (:out r) "uploaded 2"))
        (is (str/includes? (:out r) "pushed deletions 2")))
      (let [r (sync! a)]
        (is (str/includes? (:out r) "downloaded 2"))
        (is (str/includes? (:out r) "deleted locally 2")))
      (is (= (tree a) (tree b)))
      (is (= "hello from B\n" (read-str a "hello.txt")))
      (is (not (exists? a "space name.txt")))
      (is (not (exists? a "sub/deep/nested.txt")))
      (is (not (Files/exists (resolve-rel a "sub/deep") (into-array LinkOption []))) "empty parent directories are pruned"))

    (testing "a no-op sync reports no changes"
      (let [r (sync! a)]
        (is (str/includes? (:out r) "uploaded 0, downloaded 0, deleted locally 0, pushed deletions 0, conflicts 0"))))))

(deftest server-never-stores-plaintext-or-file-names
  (init!)
  (let [a (client-dir "a")
        secret "TOP-SECRET-CONTENT-9f83a1b7"
        name "very-secret-filename-7c2d.txt"]
    (write! a name (str secret "\n"))
    (sync! a)
    (is (not (server-has-text? secret)))
    (is (not (server-has-text? name)))
    (is (not (server-has-text? "very-secret-filename-7c2d")))
    (testing "the password itself is not stored either"
      (is (not (server-has-text? pw))))
    (testing "the envelope contains a wrapped key, not a raw key"
      (let [env-text (slurp (str (.resolve ^Path (:server-dir *ctx*) "envelope.edn")))]
        (is (str/includes? env-text ":wrapped-key"))
        (is (str/includes? env-text ":auth-verifier"))
        (is (not (str/includes? env-text ":vault-key")))))))

(deftest wrong-password-is-rejected-without-side-effects
  (init!)
  (let [a (client-dir "a")
        b (client-dir "b")]
    (write! a "secret.txt" "classified\n")
    (sync! a)
    (let [r (cli "sync" "--server" (url) "--dir" (str b) "--password" "not the password")]
      (is (= 1 (:code r)))
      (is (re-find #"Wrong vault password|Authentication failed" (:err r)))
      (is (= {} (tree b)) "nothing downloaded with a bad password"))
    (testing "an existing client with a bad password leaves the server state alone"
      (write! b "local.txt" "local only\n")
      (let [r (cli "sync" "--server" (url) "--dir" (str b) "--password" "bad")]
        (is (= 1 (:code r)))
        (is (not (exists? b "secret.txt")))
        (is (= "local only\n" (read-str b "local.txt"))))
      (sync! b)
      (is (= "classified\n" (read-str b "secret.txt"))))))

(deftest change-password-rewraps-the-same-key
  (init!)
  (let [a (client-dir "a")
        b (client-dir "b")]
    (write! a "a.txt" "alpha\n")
    (sync! a)
    (testing "change-password needs the old password"
      (let [r (cli "change-password" "--server" (url) "--old-password" "wrong" "--new-password" "new password 99"
                   "--kdf-iterations" kdf-iters)]
        (is (= 1 (:code r)))))
    (let [r (cli "change-password" "--server" (url) "--old-password" pw "--new-password" "new password 99"
                 "--kdf-iterations" kdf-iters)]
      (is (= 0 (:code r)) (:err r))
      (is (str/includes? (:out r) "password changed")))
    (testing "old password no longer works"
      (let [r (cli "sync" "--server" (url) "--dir" (str a) "--password" pw)]
        (is (= 1 (:code r)))))
    (testing "new password works and old data is readable (key was re-wrapped, not replaced)"
      (let [r (cli "sync" "--server" (url) "--dir" (str b) "--password" "new password 99")]
        (is (= 0 (:code r)) (:err r)))
      (is (= "alpha\n" (read-str b "a.txt")))
      (write! a "b.txt" "beta\n")
      (let [r (cli "sync" "--server" (url) "--dir" (str a) "--password" "new password 99")]
        (is (= 0 (:code r)) (:err r)))
      (let [r (cli "sync" "--server" (url) "--dir" (str b) "--password" "new password 99")]
        (is (= 0 (:code r)) (:err r)))
      (is (= (tree a) (tree b))))))

(deftest conflict-keep-both-preserves-both-versions
  (init!)
  (let [a (client-dir "a")
        b (client-dir "b")]
    (write! a "doc.txt" "base\n")
    (sync! a)
    (sync! b)
    (write! a "doc.txt" "version from A\n")
    (sync! a)
    (write! b "doc.txt" "version from B\n")
    (let [r (sync! b)]
      (is (str/includes? (:out r) "conflicts 1 (copies kept 1)"))
      (is (str/includes? (:out r) "content conflict on \"doc.txt\"")))
    (is (= "version from A\n" (read-str b "doc.txt")) "remote version keeps the original name")
    (let [cfs (conflict-files b)]
      (is (= 1 (count cfs)))
      (is (re-find #"^doc \(conflict from [a-z0-9]+ [0-9]{8}-[0-9]{6}\)\.txt$" (first cfs)))
      (is (= "version from B\n" (read-str b (first cfs)))))
    (testing "re-syncing B is a no-op: no duplicate conflict copies"
      (let [r (sync! b)]
        (is (str/includes? (:out r) "uploaded 0, downloaded 0, deleted locally 0, pushed deletions 0, conflicts 0"))
        (is (= 1 (count (conflict-files b))))))
    (testing "A receives the conflict copy too"
      (sync! a)
      (is (= (tree a) (tree b))))
    (testing "editing different files afterwards does not conflict"
      (let [cf (first (conflict-files b))]
        (write! a "doc.txt" "A edited original\n")
        (write! b cf "B edited conflict copy\n")
        (sync! a)
        (let [r (sync! b)]
          (is (str/includes? (:out r) "conflicts 0")))
        (sync! a)
        (is (= (tree a) (tree b)))
        (is (= "A edited original\n" (read-str a "doc.txt")))
        (is (= "B edited conflict copy\n" (read-str a cf)))))))

(deftest conflict-policy-local
  (testing ":local keeps the local version at the original path"
    (init!)
    (let [a (client-dir "a")
          b (client-dir "b")]
      (write! a "doc.txt" "base\n")
      (sync! a)
      (sync! b)
      (write! a "doc.txt" "remote A\n")
      (sync! a)
      (write! b "doc.txt" "local B\n")
      (let [r (sync! b "--conflict" "local")]
        (is (str/includes? (:out r) "conflicts 1 (copies kept 0)"))
        (is (str/includes? (:out r) "local version kept")))
      (is (= "local B\n" (read-str b "doc.txt")))
      (is (empty? (conflict-files b)))
      (sync! a)
      (is (= "local B\n" (read-str a "doc.txt")))
      (is (= (tree a) (tree b))))))

(deftest conflict-policy-remote
  (testing ":remote keeps the remote version at the original path"
    (init!)
    (let [a (client-dir "a")
          b (client-dir "b")]
      (write! a "doc.txt" "base\n")
      (sync! a)
      (sync! b)
      (write! a "doc.txt" "remote A\n")
      (sync! a)
      (write! b "doc.txt" "local B\n")
      (let [r (sync! b "--conflict" "remote")]
        (is (str/includes? (:out r) "conflicts 1 (copies kept 0)"))
        (is (str/includes? (:out r) "remote version kept")))
      (is (= "remote A\n" (read-str b "doc.txt")))
      (is (empty? (conflict-files b)))
      (sync! a)
      (is (= (tree a) (tree b))))))

(deftest delete-modify-conflicts
  (init!)
  (let [a (client-dir "a")
        b (client-dir "b")]
    (write! a "remote-mod.txt" "base remote\n")
    (write! a "local-mod.txt" "base local\n")
    (sync! a)
    (sync! b)

    (testing "local delete vs remote modify: remote modification wins, no data loss"
      (write! a "remote-mod.txt" "A modified this\n")
      (delete! b "remote-mod.txt")
      (sync! a)
      (let [r (sync! b)]
        (is (str/includes? (:out r) "delete/modify conflict on \"remote-mod.txt\""))
        (is (str/includes? (:out r) "conflicts 1 (copies kept 0)")))
      (is (= "A modified this\n" (read-str b "remote-mod.txt")))
      (sync! a)
      (is (= (tree a) (tree b))))

    (testing "local modify vs remote delete: local content is saved as a conflict copy"
      (delete! a "local-mod.txt")
      (sync! a)
      (write! b "local-mod.txt" "B modified this before seeing the delete\n")
      (let [r (sync! b)]
        (is (str/includes? (:out r) "conflicts 1 (copies kept 1)"))
        (is (str/includes? (:out r) "local copy kept")))
      (is (not (exists? b "local-mod.txt")) "remote deletion keeps the original path deleted")
      (let [cfs (conflict-files b)]
        (is (= 1 (count cfs)))
        (is (= "B modified this before seeing the delete\n" (read-str b (first cfs)))))
      (sync! a)
      (is (= (tree a) (tree b)))
      (is (not (exists? a "local-mod.txt")))
      (is (= 1 (count (conflict-files a)))))

    (testing "local policy: local delete and local modify both win"
      (write! a "remote-mod.txt" "A modified again\n")
      (delete! a "local-mod.txt")
      (sync! a)
      (sync! b)
      (write! a "remote-mod.txt" "A changed remote-mod\n")
      (delete! a "local-mod.txt")
      (sync! a)
      (write! b "remote-mod.txt" "B changed remote-mod\n")
      (write! b "local-mod.txt" "B recreated local-mod\n")
      (let [r (sync! b "--conflict" "local")]
        ;; remote-mod.txt is a true modify/modify conflict; local-mod.txt is
        ;; re-created after both sides agreed it was deleted, so it is a clean
        ;; local addition rather than a conflict.
        (is (str/includes? (:out r) "conflicts 1 (copies kept 0)"))
        (is (str/includes? (:out r) "uploaded 2")))
      (is (= "B changed remote-mod\n" (read-str b "remote-mod.txt")))
      (is (= "B recreated local-mod\n" (read-str b "local-mod.txt")))
      (sync! a)
      (is (= (tree a) (tree b))))))

(deftest multiple-clients-concurrent-syncs-converge
  (init!)
  (let [clients (mapv #(client-dir (str "c" %)) (range 5))
        expected (into {}
                       (for [ci (range 5), fi (range 3)]
                         [(str "client-" ci "/file-" fi ".txt") (str "payload " ci " " fi "\n")]))]
    (doseq [[ci dir] (map-indexed vector clients)]
      (doseq [fi (range 3)]
        (write! dir (str "client-" ci "/file-" fi ".txt") (str "payload " ci " " fi "\n"))))
    (let [futures (mapv (fn [dir] (future (cli "sync" "--server" (url) "--dir" (str dir)
                                             "--password" pw "--max-attempts" "40")))
                        clients)
          results (mapv deref futures)]
      (doseq [r results]
        (is (= 0 (:code r)) (str "concurrent sync failed: " (:err r) (:out r)))))
    (testing "every client converges on the union without losing any file"
      (doseq [dir clients] (sync! dir))
      (let [t (tree (first clients))]
        (is (= (set (keys expected)) (set (keys t))))
        (doseq [[p content] expected]
          (is (= (vec (.getBytes ^String content StandardCharsets/UTF_8)) (get t p)) p)))
      (doseq [dir (rest clients)]
        (is (= (tree (first clients)) (tree dir)))))
    (testing "a final round of syncs changes nothing"
      (doseq [dir clients]
        (let [r (sync! dir)]
          (is (str/includes? (:out r) "uploaded 0, downloaded 0, deleted locally 0, pushed deletions 0, conflicts 0")))))))

(deftest init-is-safe-and-manifest-rollback-is-detected
  (testing "init refuses to overwrite an existing vault"
    (init!)
    (let [r (cli "init" "--server" (url) "--password" pw "--kdf-iterations" kdf-iters)]
      (is (= 1 (:code r)))
      (is (str/includes? (:err r) "already initialised")))
    (let [r (cli "init" "--server" (url) "--password" "different password" "--kdf-iterations" kdf-iters)]
      (is (= 1 (:code r)))))
  (testing "a rolled-back server manifest is refused by clients that saw a newer version"
    (let [a (client-dir "a")
          b (client-dir "b")
          manifest-file (.resolve ^Path (:server-dir *ctx*) "manifest.vsm")]
      (write! a "one.txt" "one\n")
      (sync! a)
      (sync! b)
      (let [old-manifest (Files/readAllBytes manifest-file)]
        (write! a "two.txt" "two\n")
        (sync! a)
        (sync! b)
        (is (= "two\n" (read-str b "two.txt")))
        (Files/write manifest-file old-manifest (into-array OpenOption []))
        (write! b "three.txt" "three\n")
        (let [r (cli "sync" "--server" (url) "--dir" (str b) "--password" pw)]
          (is (= 1 (:code r)))
          (is (str/includes? (:err r) "older than the last synced version"))
          (is (exists? b "three.txt") "local files are untouched when the sync aborts"))))))

(deftest conditional-manifest-reads-and-long-poll
  (init!)
  (let [a (client-dir "a")
        conn (sync/connect (url) pw)
        r (:remote conn)
        auth (:auth-key conn)]
    (write! a "one.txt" "one\n")
    (sync! a)
    (let [full (remote/get-manifest r auth)]
      (is (= 2 (:version full)))
      (is (pos? (alength ^bytes (:bytes full)))))
    (testing "an unchanged conditional GET returns 304 without a body"
      (let [res (remote/get-manifest r auth {:known-version 2})]
        (is (= 2 (:version res)))
        (is (true? (:not-modified res)))
        (is (nil? (:bytes res)))))
    (testing "a newer version returns the body"
      (write! a "two.txt" "two\n")
      (sync! a)
      (let [res (remote/get-manifest r auth {:known-version 2})]
        (is (= 3 (:version res)))
        (is (nil? (:not-modified res)))
        (is (pos? (alength ^bytes (:bytes res))))))
    (testing "a waiting request wakes promptly when another client commits"
      (let [start (System/nanoTime)
            pending (future (remote/get-manifest r auth {:known-version 3 :wait-seconds 5}))]
        (Thread/sleep 200)
        (write! a "three.txt" "three\n")
        (sync! a)
        (let [res (deref pending 3000 ::timeout)
              elapsed-ms (quot (- (System/nanoTime) (long start)) 1000000)]
          (is (map? res) "waiting request should complete")
          (is (= 4 (:version res)))
          (is (nil? (:not-modified res)))
          (is (< elapsed-ms 3000) "a manifest commit should wake the waiter"))))
    (testing "the wait is bounded and returns 304 on timeout"
      (let [start (System/nanoTime)
            res (remote/get-manifest r auth {:known-version 4 :wait-seconds 1})
            elapsed-ms (quot (- (System/nanoTime) (long start)) 1000000)]
        (is (= 4 (:version res)))
        (is (true? (:not-modified res)))
        (is (>= elapsed-ms 800))))
    (testing "changing the password wakes and invalidates an in-flight wait"
      (let [pending (future (remote/get-manifest r auth {:known-version 4 :wait-seconds 5}))]
        (Thread/sleep 200)
        (let [change (cli "change-password" "--server" (url) "--old-password" pw
                          "--new-password" "new password for watch tests"
                          "--kdf-iterations" kdf-iters)]
          (is (= 0 (:code change)) (:err change)))
        (let [outcome (try
                        (deref pending 2000 ::timeout)
                        (catch Throwable t t))
              cause (or (ex-cause outcome) outcome)]
          (is (not= ::timeout outcome) "password change should wake the waiter")
          (is (= :unauthorized (:type (ex-data cause)))))))))

(deftest reusable-connection-and-local-only-short-circuit
  (init!)
  (let [a (client-dir "a")
        conn (sync/connect (url) pw)]
    (write! a "one.txt" "one\n")
    (let [first-sync (sync/sync-with-connection conn {:dir (str a) :conflict-policy :keep-both})]
      (is (= 1 (:uploaded (:stats first-sync)))))
    (testing "a reused connection performs another local sync"
      (write! a "two.txt" "two\n")
      (let [second-sync (sync/sync-with-connection conn {:dir (str a) :conflict-policy :keep-both})]
        (is (= 1 (:uploaded (:stats second-sync))))))
    (testing "with skip enabled an unchanged local tree makes no server request"
      ;; Stop the server to prove the no-op path does not touch the network.
      ((:stop (:server *ctx*)))
      (let [res (sync/sync-with-connection conn {:dir (str a)
                                                 :conflict-policy :keep-both
                                                 :skip-when-locally-unchanged true})]
        (is (= 3 (:version res)))
        (is (= 0 (get-in res [:stats :uploaded])))
        (is (= 0 (get-in res [:stats :downloaded]))))
      (testing "a local change still requires the server"
        (write! a "three.txt" "three\n")
        (is (thrown? Throwable
                     (sync/sync-with-connection conn {:dir (str a)
                                                      :conflict-policy :keep-both
                                                      :skip-when-locally-unchanged true})))))))

(deftest watch-mode-pulls-remote-and-pushes-local-changes
  (init!)
  (let [a (client-dir "a")
        b (client-dir "b")]
    (write! a "one.txt" "one\n")
    (sync! a)
    (let [watch (future (cli "sync" "--server" (url) "--dir" (str b)
                             "--password" pw "--interval" "1"))]
      (try
        (is (wait-until #(exists? b "one.txt") 5000) "watch client should perform its initial sync")
        (testing "a remote change wakes the watcher instead of waiting a full slow poll"
          (write! a "two.txt" "two\n")
          (sync! a)
          (is (wait-until #(exists? b "two.txt") 3000) "watch client should receive the remote change"))
        (testing "local edits are still synced on the interval while the watcher is idle"
          (let [conn (sync/connect (url) pw)
                before (:version (remote/get-manifest (:remote conn) (:auth-key conn)))]
            (write! b "local.txt" "local\n")
            (is (wait-until
                 (fn []
                   (> (:version (remote/get-manifest (:remote conn) (:auth-key conn))) before))
                 4000)
                "watch client should upload local changes")
            (sync! a)
            (is (= "local\n" (read-str a "local.txt")))))
        (finally
          (future-cancel watch)
          (try (deref watch 1000 nil) (catch Throwable _ nil))
          (Thread/sleep 150))))))

(deftest routine-no-change-requests-are-quiet-at-info-level
  (init!)
  (let [a (client-dir "a")
        conn (sync/connect (url) pw)
        logs (:logs *ctx*)]
    (reset! logs [])
    (is (string? (slurp (str (url) "/healthz"))))
    (is (string? (slurp (str (url) "/api/v1/info"))))
    (let [res (remote/get-manifest (:remote conn) (:auth-key conn) {:known-version 1})]
      (is (true? (:not-modified res))))
    (Thread/sleep 150)
    (testing "health checks, info polls and unchanged manifest polls emit no info logs"
      (is (empty? @logs)))
    (testing "real changes are still logged"
      (write! a "one.txt" "one\n")
      (sync/sync-with-connection conn {:dir (str a) :conflict-policy :keep-both})
      (is (wait-until #(seq @logs) 2000))
      (is (some #(str/includes? % "PUT /api/v1/manifest") @logs))
      (is (some #(str/includes? % "GET /api/v1/manifest") @logs))
      (is (not-any? #(str/includes? % " -> 304") @logs)))))

(deftest debug-log-level-includes-routine-requests
  (let [debug-dir (.resolve (base-dir) "debug-server")
        logs (atom [])
        srv (server/start-server {:data-dir (str debug-dir) :port 0
                                  :log-level :debug
                                  :log-fn #(swap! logs conj %)})]
    (try
      (let [u (str "http://127.0.0.1:" (:port srv))
            init (cli "init" "--server" u "--password" pw "--kdf-iterations" kdf-iters)]
        (is (= 0 (:code init)) (:err init))
        (reset! logs [])
        (slurp (str u "/healthz"))
        (slurp (str u "/api/v1/info"))
        (let [conn (sync/connect u pw)]
          (is (true? (:not-modified (remote/get-manifest (:remote conn) (:auth-key conn)
                                                         {:known-version 1})))))
        (is (wait-until #(and (some (fn [line] (str/includes? line "GET /healthz")) @logs)
                              (some (fn [line] (str/includes? line "GET /api/v1/info")) @logs)
                              (some (fn [line] (str/includes? line "GET /api/v1/manifest")) @logs))
                        2000)))
      (finally
        ((:stop srv))))))

(deftest cli-usage-and-validation-errors
  (is (= 0 (:code (cli "version"))))
  (is (str/includes? (:out (cli "version")) "blindmirror 0.1.0"))
  (is (= 0 (:code (cli "help"))))
  (is (= 1 (:code (cli "no-such-command"))))
  (is (= 1 (:code (cli "sync" "--server" (url) "--dir" "/tmp/x" "--password" pw "--conflict" "bogus"))))
  (is (= 1 (:code (cli "sync" "--server" (url) "--password" pw))))
  (is (= 1 (:code (cli "sync" "--dir" "/tmp/x" "--password" pw))))
  (is (= 1 (:code (cli "init" "--server" "ftp://example.com" "--password" pw))))
  (is (= 1 (:code (cli "init" "--server" (url) "--password" pw "--kdf-iterations" "5"))))
  (is (= 1 (:code (cli "server" "--data-dir" "/tmp/x" "--log-level" "verbose"))))
  (is (= 1 (:code (cli "sync" "--server" (url) "--dir" "/tmp/x" "--conflict" "keep-both" "--bogus" "1"))))
  (is (= 1 (:code (cli "sync" "--server" "http://127.0.0.1:1" "--dir" "/tmp/x" "--password" pw)))))
