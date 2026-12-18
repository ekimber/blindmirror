(ns blindmirror.sync
  "Three-way synchronisation between a local directory and an encrypted vault.

  The client keeps a snapshot of the last server manifest it successfully
  synchronised (the \"base\") in <dir>/.blindmirror/state.edn.  A sync compares
  base, local tree and remote manifest per path:

      local changed?   remote changed?   action
      no               no                nothing
      no               yes               apply remote change locally
      yes              no                upload local change / tombstone
      yes              yes               if both sides agree, converge;
                                         otherwise resolve a conflict

  Manifest updates use optimistic concurrency (If-Match on the server's
  version).  If another client commits first, the sync re-pulls and re-plans;
  remote changes materialised so far are recorded in the base snapshot, so
  retries are both safe and convergent."
  (:require [clojure.string :as str]
            [blindmirror.crypto :as crypto]
            [blindmirror.remote :as remote]
            [blindmirror.util :as util])
  (:import (java.io File)
           (java.nio.channels FileChannel FileLock OverlappingFileLockException)
           (java.nio.charset StandardCharsets)
           (java.nio.file CopyOption FileVisitResult Files LinkOption OpenOption Path Paths SimpleFileVisitor
                          StandardCopyOption StandardOpenOption)
           (java.nio.file.attribute BasicFileAttributes FileTime)
           (java.util Arrays)))

(set! *warn-on-reflection* true)

(def state-dir-name ".blindmirror")
(def state-format 1)
(def manifest-format 1)
(def conflict-policies #{:keep-both :local :remote})

;; ---------------------------------------------------------------------------
;; Local state, directory lock and scanning
;; ---------------------------------------------------------------------------

(defn ensure-root!
  "Ensure the sync directory exists and return its real, absolute path."
  ^Path [dir]
  (when (or (nil? dir) (str/blank? (str dir)))
    (throw (util/ex "Sync requires --dir DIR." {:type :invalid-input})))
  (let [p (-> (Paths/get (str dir) (into-array String [])) .toAbsolutePath .normalize)]
    (util/ensure-dir! p)
    (.toRealPath p (into-array LinkOption []))))

(defn- state-dir ^Path [^Path root] (.resolve root ^String state-dir-name))
(defn- state-file ^Path [^Path root] (.resolve (state-dir root) "state.edn"))
(defn- lock-file ^Path [^Path root] (.resolve (state-dir root) "lock"))
(defn- tmp-dir ^Path [^Path root] (.resolve (state-dir root) "tmp"))

(defn- fresh-state [device-id]
  {:format state-format :vault-id nil :device-id device-id :server-version 0 :entries {}})

(defn load-state [^Path root]
  (let [f (state-file root)]
    (if (Files/isRegularFile f (into-array LinkOption []))
      (let [s (try (util/read-edn-file f)
                   (catch Exception e
                     (throw (util/ex :invalid-state (str "Could not read " f ": " (.getMessage e))))))]
        (when-not (and (map? s) (= state-format (:format s)) (map? (:entries s)))
          (throw (util/ex :invalid-state (str "Unrecognised sync state in " f))))
        (when-not (string? (:device-id s))
          (throw (util/ex :invalid-state "Sync state is missing :device-id.")))
        s)
      (fresh-state (util/uuid-str)))))

(defn save-state! [^Path root state]
  (util/ensure-dir! (state-dir root))
  (util/atomic-write-bytes! (state-file root) (crypto/utf8 (str (pr-str (assoc state :format state-format)) "\n")) "rw-------"))

(defn with-dir-lock
  "Run `f` while holding an exclusive lock for this sync directory."
  [^Path root f]
  (let [d (util/ensure-dir! (state-dir root))
        lf (lock-file root)]
    (with-open [ch (FileChannel/open lf (into-array OpenOption [StandardOpenOption/CREATE StandardOpenOption/WRITE]))]
      (let [^FileLock lock (try (.tryLock ch) (catch OverlappingFileLockException _ nil))]
        (when-not lock
          (throw (util/ex :locked "Another sync is already running for this directory.")))
        (try
          (f)
          (finally
            (try (.release lock) (catch Exception _))))))))

(defn- rel-string [^Path root ^Path file]
  (str/replace (str (.relativize root file)) (str File/separator) "/"))

(defn scan-local
  "Return {relative-path {:size long :mtime ms :sha256 hex}} for regular files
  under root.  The reserved top-level .blindmirror directory and symlinks are
  skipped.  Hashing file contents (not trusting mtimes) makes change detection
  reliable across editors and filesystems."
  [^Path root]
  (let [result (volatile! {})
        state-d (state-dir root)]
    (Files/walkFileTree
     root
     (proxy [SimpleFileVisitor] []
       (preVisitDirectory [dir _attrs]
         (if (.equals ^Path dir state-d)
           FileVisitResult/SKIP_SUBTREE
           FileVisitResult/CONTINUE))
       (postVisitDirectory [_dir _exc]
         FileVisitResult/CONTINUE)
       (visitFile [^Path file ^BasicFileAttributes attrs]
         (when (and (.isRegularFile attrs) (not (.isSymbolicLink attrs)))
           (let [rel (rel-string root file)]
             (when-not (util/rel-path? rel)
               (throw (util/ex :unsupported-filename
                               (str "Unsupported file name (cannot be represented safely in a manifest): " (pr-str rel)))))
             (try
               (let [sha (util/sha256-file file)]
                 (vswap! result assoc rel {:size (long (.size attrs))
                                           :mtime (.toMillis (.lastModifiedTime attrs))
                                           :sha256 sha}))
               (catch java.nio.file.NoSuchFileException _ nil))))
         FileVisitResult/CONTINUE)
       (visitFileFailed [^Path file ^Throwable exc]
         (throw (ex-info (str "Could not scan " file ": " (.getMessage exc)) {:type :scan-failed} exc)))))
    @result))

;; ---------------------------------------------------------------------------
;; Manifest helpers and connection setup
;; ---------------------------------------------------------------------------

(defn connect
  "Fetch the envelope, unwrap the vault key with `password`, and return a
  connection map used by the sync operations."
  [server-url password]
  (let [r (remote/make-remote server-url)
        env (remote/get-envelope r)]
    (when-not env
      (throw (util/ex :not-initialized "Vault is not initialised on the server. Run `blindmirror init` first.")))
    (let [{:keys [vault-key auth-key]} (crypto/unlock-keys password env)]
      {:remote r :envelope env :vault-key vault-key :auth-key auth-key})))

(defn- pull-manifest
  ([conn]
   (pull-manifest conn nil))
  ([{:keys [remote vault-key auth-key]} opts]
   (let [{:keys [version bytes not-modified]} (remote/get-manifest remote auth-key (or opts {}))
         version (long version)]
     (cond
       not-modified
       {:version version :not-modified true}

       (zero? version)
       (throw (util/ex :not-initialized "Vault has no manifest yet. Re-run `blindmirror init` to finish initialisation."))

       :else
       (let [manifest (try
                        (crypto/decrypt-manifest vault-key version bytes)
                        (catch Exception e
                          (throw (util/ex :manifest-corrupt
                                          "Could not decrypt the server manifest (corrupted data or wrong key)."
                                          {:cause (str e)}))))]
         (util/validate-manifest! manifest)
         {:version version :manifest manifest})))))

(defn init-vault!
  "Initialise a new vault on the server.  Creates the password-wrapped vault key
  and an empty, encrypted manifest.  Safe to re-run with the same password to
  finish a partially completed initialisation; an already-initialised vault is
  never overwritten."
  [server-url password {:keys [iterations] :or {iterations crypto/default-kdf-iterations}}]
  (let [r (remote/make-remote server-url)
        existing (remote/get-envelope r)
        created? (nil? existing)
        conn (if created?
               (let [vault-key (crypto/random-bytes 32)
                     env (crypto/wrap-vault-key vault-key password {:iterations iterations})]
                 (remote/put-envelope r env nil)
                 (let [{:keys [auth-key]} (crypto/unlock-keys password env)]
                   {:remote r :envelope env :vault-key vault-key :auth-key auth-key}))
               (assoc (connect server-url password) :remote r))
        current (remote/get-manifest r (:auth-key conn))]
    (if (pos? (long (:version current)))
      (if created?
        (throw (util/ex :already-initialized "Vault was initialised concurrently by another client."))
        (throw (util/ex :already-initialized "This vault is already initialised. Use `blindmirror sync` instead.")))
      (let [vault-id (util/uuid-str)
            manifest {:format manifest-format :vault-id vault-id :entries {}}
            ciphertext (crypto/encrypt-manifest (:vault-key conn) 1 manifest)
            resp (remote/put-manifest r (:auth-key conn) 0 ciphertext)]
        (if (:ok resp)
          {:vault-id vault-id :version (:version resp) :iterations (:iterations (:envelope conn))}
          (throw (util/ex :already-initialized "Vault was initialised concurrently by another client.")))))))

(defn change-password!
  "Re-wrap the same vault key under a new password.  File ciphertext and the
  manifest are unchanged; other clients must switch to the new password."
  [server-url old-password new-password {:keys [iterations]}]
  (let [r (remote/make-remote server-url)
        env (remote/get-envelope r)]
    (when-not env
      (throw (util/ex :not-initialized "Vault is not initialised on the server.")))
    (let [{:keys [vault-key auth-key]} (crypto/unlock-keys old-password env)
          new-env (crypto/wrap-vault-key vault-key new-password
                                         {:iterations (or iterations (:iterations env) crypto/default-kdf-iterations)})]
      (remote/put-envelope r new-env auth-key)
      true)))

;; ---------------------------------------------------------------------------
;; Pure merge plan
;; ---------------------------------------------------------------------------

(defn- alive? [entry]
  (boolean (and entry (not (:deleted entry)))))

(defn- same-content? [local entry]
  (boolean (and local (alive? entry)
                (= (:sha256 local) (:sha256 entry))
                (= (long (:size local)) (long (:size entry))))))

(defn- local-change [base-entry local-entry]
  (let [b-alive? (alive? base-entry)]
    (cond
      (and b-alive? (nil? local-entry)) :deleted
      (and b-alive? (not (same-content? local-entry base-entry))) :modified
      (and (not b-alive?) local-entry) :added
      :else nil)))

(defn- locally-changed? [^Path root base-entries]
  (let [local (scan-local root)]
    (boolean
     (some (fn [path]
             (local-change (get base-entries path) (get local path)))
           (into (set (keys base-entries)) (keys local))))))

(defn- alive-entry [local blob-id device-id ^long now]
  {:deleted false
   :blob-id blob-id
   :size (long (:size local))
   :sha256 (:sha256 local)
   :mtime (long (:mtime local))
   :updated-at now
   :device device-id})

(defn- tombstone-entry [device-id ^long now]
  {:deleted true :updated-at now :device device-id})

(defn- split-name [^String fname]
  (let [i (.lastIndexOf fname ".")]
    (if (and (> i 0) (< (inc i) (count fname)))
      [(subs fname 0 i) (subs fname i)]
      [fname ""])))

(defn- conflict-candidate [path taken device-id now n]
  (let [idx (.lastIndexOf ^String path "/")
        dir (if (neg? idx) "" (subs path 0 (inc idx)))
        fname (if (neg? idx) path (subs path (inc idx)))
        [stem ext] (split-name fname)
        short-id (let [s (str/replace (subs (str device-id) 0 (min 8 (count (str device-id)))) #"[^A-Za-z0-9]" "")]
                   (if (str/blank? s) "client" s))
        label (str "conflict from " short-id " " (util/utc-stamp now) (when (> (long n) 1) (str " " n)))
        cand (str dir stem " (" label ")" ext)]
    (when-not (util/rel-path? cand)
      (throw (util/ex "Could not construct a safe conflict file name." {:type :invalid-input})))
    [(not (contains? taken cand)) cand]))

(defn- choose-conflict-path [^Path root path taken device-id now]
  (loop [n 1]
    (when (> n 10000)
      (throw (util/ex "Could not find a free conflict file name." {:type :sync-conflict})))
    (let [[free? cand] (conflict-candidate path taken device-id now n)]
      (if (and free?
               (not (Files/exists (.resolve root ^String cand) (into-array LinkOption []))))
        cand
        (recur (inc n))))))

(defn build-plan
  "Compute a merge plan without touching the filesystem (apart from checking
  whether candidate conflict-copy names already exist).  `blob-id-for` is
  called as (blob-id-for path local-entry) for every alive patch."
  [{:keys [^Path root base remote local device-id now policy blob-id-for taken]}]
  (let [all-paths (sort (into (set (keys base)) (concat (keys remote) (keys local))))
        init {:ops [] :base-updates {} :patches {} :events [] :conflict-paths []
              :taken (into (set taken) all-paths)
              :stats {:downloaded 0 :deleted-local 0 :conflicts 0 :conflict-copies 0}}
        acc
        (reduce
         (fn [acc path]
           (let [b (get base path)
                 r (get remote path)
                 l (get local path)
                 lc (local-change b l)
                 rc (not= r b)
                 patch! (fn [a entry] (assoc-in a [:patches path] entry))
                 base! (fn [a entry] (assoc-in a [:base-updates path] entry))
                 op! (fn [a op] (update a :ops conj op))
                 stat! (fn [a k] (update-in a [:stats k] inc))
                 event! (fn [a msg] (update a :events conj msg))]
             (cond
               ;; ---- local unchanged -------------------------------------------------
               (nil? lc)
               (if-not rc
                 acc
                 (cond
                   (alive? r)
                   (-> acc
                       (op! {:op :write-remote :path path :entry r})
                       (base! r)
                       (stat! :downloaded))

                   (some? l)
                   (-> acc
                       (op! {:op :delete-local :path path})
                       (base! r)
                       (stat! :deleted-local))

                   :else
                   (base! r)))

               ;; ---- local changed, remote unchanged --------------------------------
               (not rc)
               (if (= lc :deleted)
                 (patch! acc (tombstone-entry device-id now))
                 (patch! acc (alive-entry l (blob-id-for path l) device-id now)))

               ;; ---- both sides changed ---------------------------------------------
               (= lc :deleted)
               (if (alive? r)
                 (-> acc
                     (op! {:op :write-remote :path path :entry r})
                     (base! r)
                     (stat! :downloaded)
                     (stat! :conflicts)
                     (event! (str "delete/modify conflict on " (pr-str path) ": remote modification kept")))
                 ;; Both sides deleted the file: converge on the remote tombstone.
                 (base! r))

               ;; local has content; remote either has different content, a tombstone, or nothing
               (not (alive? r))
               (case policy
                 :local
                 (-> acc
                     (patch! (alive-entry l (blob-id-for path l) device-id now))
                     (stat! :conflicts)
                     (event! (str "delete/modify conflict on " (pr-str path) ": local file kept")))

                 :remote
                 (-> acc
                     (op! {:op :delete-local :path path})
                     (base! r)
                     (stat! :deleted-local)
                     (stat! :conflicts)
                     (event! (str "delete/modify conflict on " (pr-str path) ": remote deletion kept")))

                 ;; :keep-both
                 (let [q (choose-conflict-path root path (:taken acc) device-id now)]
                   (-> acc
                       (update :taken conj q)
                       (update :conflict-paths conj q)
                       (op! {:op :copy-local :from path :to q})
                       (op! {:op :delete-local :path path})
                       (base! r)
                       (assoc-in [:patches q] (alive-entry l (blob-id-for q l) device-id now))
                       (stat! :deleted-local)
                       (stat! :conflicts)
                       (stat! :conflict-copies)
                       (event! (str "delete/modify conflict on " (pr-str path) ": local copy kept at " (pr-str q))))))

               (same-content? l r)
               (base! acc r)

               :else
               (case policy
                 :local
                 (-> acc
                     (patch! (alive-entry l (blob-id-for path l) device-id now))
                     (stat! :conflicts)
                     (event! (str "content conflict on " (pr-str path) ": local version kept")))

                 :remote
                 (-> acc
                     (op! {:op :write-remote :path path :entry r})
                     (base! r)
                     (stat! :downloaded)
                     (stat! :conflicts)
                     (event! (str "content conflict on " (pr-str path) ": remote version kept")))

                 ;; :keep-both
                 (let [q (choose-conflict-path root path (:taken acc) device-id now)]
                   (-> acc
                       (update :taken conj q)
                       (update :conflict-paths conj q)
                       (op! {:op :copy-local :from path :to q})
                       (op! {:op :write-remote :path path :entry r})
                       (base! r)
                       (assoc-in [:patches q] (alive-entry l (blob-id-for q l) device-id now))
                       (stat! :downloaded)
                       (stat! :conflicts)
                       (stat! :conflict-copies)
                       (event! (str "content conflict on " (pr-str path) ": remote version kept at "
                                    (pr-str path) ", local copy kept at " (pr-str q)))))))))
         init
         all-paths)
        patches (:patches acc)
        uploads (->> patches
                     (remove (fn [[_ e]] (:deleted e)))
                     (sort-by key)
                     (mapv (fn [[p e]] {:path p :entry e})))
        pushed-deletes (count (filter (fn [[_ e]] (:deleted e)) patches))
        proposed (merge remote patches)
        stats (assoc (:stats acc)
                     :uploaded (count uploads)
                     :pushed-deletes pushed-deletes)]
    (util/validate-manifest! {:format manifest-format :vault-id "pending" :entries proposed})
    {:ops (:ops acc)
     :base-updates (:base-updates acc)
     :patches patches
     :proposed-entries proposed
     :uploads uploads
     :events (:events acc)
     :conflict-paths (:conflict-paths acc)
     :stats stats}))

;; ---------------------------------------------------------------------------
;; Materialising a plan
;; ---------------------------------------------------------------------------

(defn- decrypt-and-verify-blob [{:keys [remote vault-key auth-key]} entry]
  (let [blob-id (:blob-id entry)
        ciphertext (remote/get-blob remote auth-key blob-id)]
    (when-not ciphertext
      (throw (util/ex :missing-blob (str "Server is missing blob " blob-id " for a manifest entry."))))
    (let [plain (try
                  (crypto/decrypt-blob vault-key blob-id ciphertext)
                  (catch Exception e
                    (throw (util/ex :corrupt-blob
                                    (str "Blob " blob-id " failed authentication/decryption.")
                                    {:cause (str e)}))))]
      (when-not (and (= (alength ^bytes plain) (long (:size entry)))
                     (= (util/sha256-hex-bytes plain) (:sha256 entry)))
        (throw (util/ex :corrupt-blob (str "Blob " blob-id " does not match the manifest size/hash."))))
      plain)))

(defn- write-local-file! [^Path root path ^bytes data ^long mtime]
  (let [target (util/local-path root path)]
    (when (Files/isSymbolicLink target)
      (throw (util/ex :unsafe-path (str "Refusing to overwrite symlink: " (pr-str path)))))
    (when (Files/isDirectory target (into-array LinkOption []))
      (throw (util/ex :local-conflict (str "Cannot write file because a directory exists at " (pr-str path)))))
    (util/ensure-dir! (.getParent target))
    (util/atomic-write-bytes! target data "rw-r--r--")
    (try
      (Files/setLastModifiedTime target (FileTime/fromMillis mtime))
      (catch Exception _))
    target))

(defn- apply-op! [^Path root conn {:keys [op path from to entry]}]
  (case op
    :copy-local
    (let [src (util/local-path root from)
          dst (util/local-path root to)]
      (when-not (Files/isRegularFile src (into-array LinkOption []))
        (throw (util/ex :local-changed (str "Local file disappeared during sync: " (pr-str from)))))
      (util/ensure-dir! (.getParent dst))
      (try
        (let [^"[Ljava.nio.file.CopyOption;" copy-opts
              (into-array CopyOption [StandardCopyOption/COPY_ATTRIBUTES])]
          (Files/copy src dst copy-opts))
        (catch java.nio.file.FileAlreadyExistsException _
          (throw (util/ex :local-changed (str "Conflict copy target already exists: " (pr-str to)))))))

    :write-remote
    (let [plain (decrypt-and-verify-blob conn entry)]
      (write-local-file! root path plain (long (:mtime entry))))

    :delete-local
    (let [target (util/local-path root path)]
      (when (and (Files/isDirectory target (into-array LinkOption []))
                 (not (Files/isSymbolicLink target)))
        (throw (util/ex :local-conflict (str "Cannot delete directory in place of file: " (pr-str path)))))
      (Files/deleteIfExists target)
      (util/delete-empty-parents! root target))

    (throw (util/ex (str "Unknown sync operation: " op) {:type :internal-error}))))

(defn- set-base-entry [entries path entry]
  (if (nil? entry)
    (dissoc entries path)
    (assoc entries path entry)))

(defn- apply-plan!
  "Apply remote-side materialisations, updating and persisting the base snapshot
  as each operation succeeds.  Returns the updated state."
  [^Path root conn state plan]
  (let [base-updates (:base-updates plan)
        priority {:copy-local 0 :write-remote 1 :delete-local 2}
        ops (sort-by #(get priority (:op %) 9) (:ops plan))
        state-after-ops
        (loop [ops (seq ops), entries (:entries state)]
          (if-let [op (first ops)]
            (do
              (apply-op! root conn op)
              (let [p (:path op)
                    entries' (if (contains? base-updates p)
                               (set-base-entry entries p (get base-updates p))
                               entries)]
                (when (not= entries entries')
                  (save-state! root (assoc state :entries entries')))
                (recur (next ops) entries')))
            entries))
        op-paths (set (map :path ops))
        remaining (apply dissoc base-updates op-paths)
        entries' (reduce-kv (fn [m p e] (set-base-entry m p e)) state-after-ops remaining)
        state' (assoc state :entries entries')]
    (when (not= entries' (:entries state))
      (save-state! root state'))
    state'))

(defn- try-upload-patches!
  "Upload encrypted blobs for all alive patches.  Returns :ok, or
  :local-changed when a file was modified/disappeared between scanning and
  uploading (the caller then retries with a fresh scan)."
  [^Path root conn uploaded {:keys [uploads]}]
  (try
    (doseq [{:keys [path entry]} uploads]
      (let [blob-id (:blob-id entry)]
        (when-not (contains? @uploaded blob-id)
          (let [local-path* (util/local-path root path)
                data (try
                       (Files/readAllBytes local-path*)
                       (catch java.nio.file.NoSuchFileException _
                         (throw (util/ex :local-changed (str "Local file disappeared during sync: " (pr-str path))))))
                size (alength ^bytes data)
                sha (util/sha256-hex-bytes data)]
            (when-not (and (= size (long (:size entry))) (= sha (:sha256 entry)))
              (throw (util/ex :local-changed (str "Local file changed during sync: " (pr-str path)))))
            (let [ciphertext (crypto/encrypt-blob (:vault-key conn) blob-id data)
                  result (remote/put-blob (:remote conn) (:auth-key conn) blob-id ciphertext)]
              (when (= result :conflict)
                (throw (util/ex :blob-conflict (str "Server already has different ciphertext for blob " blob-id "."))))
              (swap! uploaded conj blob-id))))))
    :ok
    (catch clojure.lang.ExceptionInfo e
      (if (= :local-changed (:type (ex-data e)))
        :local-changed
        (throw e)))))

;; ---------------------------------------------------------------------------
;; Public sync entry point
;; ---------------------------------------------------------------------------

(defn- validate-sync-options! [conflict-policy max-attempts]
  (when-not (contains? conflict-policies conflict-policy)
    (throw (util/ex (str "Unknown conflict policy: " (pr-str conflict-policy)) {:type :invalid-input})))
  (when (< (long max-attempts) 1)
    (throw (util/ex ":max-attempts must be at least 1." {:type :invalid-input}))))

(defn- no-op-result [^long version]
  {:version version
   :stats {:uploaded 0 :downloaded 0 :deleted-local 0 :pushed-deletes 0
           :conflicts 0 :conflict-copies 0}
   :events []
   :conflict-paths []
   :attempts 1})

(defn sync-with-connection
  "Run one complete three-way sync using an existing connection returned by
  `connect`.  The connection may be reused for later syncs; this is what lets
  watch mode avoid reconnecting and re-running PBKDF2 on every interval.

  Accepts the same options as `sync-once` except :server-url and :password,
  plus :skip-when-locally-unchanged.  When that flag is true and the local
  tree still matches the base snapshot, no server request is made at all."
  [conn {:keys [dir conflict-policy max-attempts log-fn skip-when-locally-unchanged]
         :or {conflict-policy :keep-both max-attempts 20}}]
  (validate-sync-options! conflict-policy max-attempts)
  (let [max-attempts (long max-attempts)
        root (ensure-root! dir)]
    (with-dir-lock
      root
      (fn []
        (let [initial-state (load-state root)
              initial-entries (or (:entries initial-state) {})
              local-changed? (locally-changed? root initial-entries)
              known-version (when (and (not local-changed?)
                                       (string? (:vault-id initial-state))
                                       (pos? (long (or (:server-version initial-state) 0))))
                              (long (:server-version initial-state)))
              device-id (:device-id initial-state)
              blob-cache (atom {})
              uploaded (atom #{})
              blob-id-for (fn [path local-entry]
                            (let [k [path (:sha256 local-entry)]]
                              (or (get @blob-cache k)
                                  (let [id (util/uuid-str)]
                                    (swap! blob-cache assoc k id)
                                    id))))]
          (if (and skip-when-locally-unchanged (not local-changed?))
            (no-op-result (long (or (:server-version initial-state) 0)))
            (loop [attempt 1
                   base-state initial-state
                   totals {:downloaded 0 :deleted-local 0 :conflicts 0 :conflict-copies 0}
                   events []
                   conflict-paths []
                   pull-opts (when known-version {:known-version known-version})]
              (let [{:keys [version manifest not-modified]} (pull-manifest conn pull-opts)]
                (if not-modified
                  (no-op-result (long version))
                  (let [vault-id (:vault-id manifest)
                        _ (when (and (:vault-id base-state) (not= (:vault-id base-state) vault-id))
                            (throw (util/ex :vault-mismatch
                                            "The remote vault is not the one this directory was synced with (vault id mismatch).")))
                        _ (when (< (long version) (long (or (:server-version base-state) 0)))
                            (throw (util/ex :manifest-rollback
                                            "Server manifest version is older than the last synced version; refusing to continue.")))
                        remote-entries (or (:entries manifest) {})
                        base-entries (or (:entries base-state) {})
                        state (assoc base-state :vault-id vault-id :device-id device-id)
                        local (scan-local root)
                        now (util/now-ms)
                        plan (build-plan {:root root
                                          :base base-entries
                                          :remote remote-entries
                                          :local local
                                          :device-id device-id
                                          :now now
                                          :policy conflict-policy
                                          :blob-id-for blob-id-for
                                          :taken (into (set (keys local))
                                                       (concat (keys remote-entries) (keys base-entries)))})
                        totals' (merge-with + totals (select-keys (:stats plan) [:downloaded :deleted-local :conflicts :conflict-copies]))
                        events' (into events (:events plan))
                        conflict-paths' (into conflict-paths (:conflict-paths plan))
                        state (apply-plan! root conn state plan)
                        upload-result (try-upload-patches! root conn uploaded plan)]
                    (cond
                      ;; A file changed between scan and upload: rescan and replan.
                      (= upload-result :local-changed)
                      (if (< attempt max-attempts)
                        (do
                          (when log-fn (log-fn (str "local file changed during sync (attempt " attempt "); retrying")))
                          (recur (inc attempt) state totals' events' conflict-paths' nil))
                        (throw (util/ex :sync-conflict
                                        (str "Local files kept changing; could not complete sync after " max-attempts " attempts."))))

                      ;; Nothing to publish (only remote changes were materialised):
                      ;; just persist the new base snapshot, no manifest commit needed.
                      (empty? (:patches plan))
                      (let [final-state (assoc state
                                               :entries remote-entries
                                               :server-version version
                                               :vault-id vault-id
                                               :device-id device-id)]
                        (save-state! root final-state)
                        {:version version
                         :stats (assoc totals' :uploaded 0 :pushed-deletes 0)
                         :events events'
                         :conflict-paths conflict-paths'
                         :attempts attempt})

                      :else
                      (let [proposed (:proposed-entries plan)
                            manifest' {:format manifest-format :vault-id vault-id :entries proposed}
                            _ (util/validate-manifest! manifest')
                            new-version (inc version)
                            ciphertext (crypto/encrypt-manifest (:vault-key conn) new-version manifest')
                            resp (remote/put-manifest (:remote conn) (:auth-key conn) version ciphertext)]
                        (if (:ok resp)
                          (let [final-state (assoc state
                                                   :entries proposed
                                                   :server-version (:version resp)
                                                   :vault-id vault-id
                                                   :device-id device-id)]
                            (save-state! root final-state)
                            {:version (:version resp)
                             :stats (assoc totals'
                                           :uploaded (:uploaded (:stats plan))
                                           :pushed-deletes (:pushed-deletes (:stats plan)))
                             :events events'
                             :conflict-paths conflict-paths'
                             :attempts attempt})
                          (if (< attempt max-attempts)
                            (do
                              (when log-fn (log-fn (str "manifest changed on the server (attempt " attempt "); retrying")))
                              (recur (inc attempt) state totals' events' conflict-paths' nil))
                            (throw (util/ex :sync-conflict
                                            (str "Could not commit after " max-attempts
                                                 " attempts because other clients kept updating the manifest.")))))))))))))))))

(defn sync-once
  "Run one complete three-way sync.

  Options:
    :server-url      vault server base URL
    :password        vault password
    :dir             local directory to synchronise
    :conflict-policy :keep-both (default), :local or :remote
    :max-attempts    retry budget for optimistic-concurrency races (default 20)
    :log-fn          optional (fn [line]) for progress/retry messages

  Returns {:version long :stats {...} :events [...] :conflict-paths [...]
           :attempts n}."
  [{:keys [server-url password conflict-policy max-attempts] :as opts
    :or {conflict-policy :keep-both max-attempts 20}}]
  (validate-sync-options! conflict-policy max-attempts)
  (let [conn (connect server-url password)]
    (sync-with-connection conn opts)))
