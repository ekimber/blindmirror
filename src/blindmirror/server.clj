(ns blindmirror.server
  "HTTP server and encrypted-at-rest storage.

  The server only ever persists:
    * envelope.edn  - the password-wrapped vault key and public KDF parameters
    * manifest.vsm  - opaque AES-GCM ciphertext plus a clear version header
    * blobs/<id>.bin - opaque AES-GCM ciphertext

  It never sees the vault password, the unwrapped vault key, file names or
  plaintext contents."
  (:require [clojure.string :as str]
            [blindmirror.crypto :as crypto]
            [blindmirror.util :as util])
  (:import (com.sun.net.httpserver HttpExchange HttpHandler HttpServer)
           (java.io InputStream OutputStream)
           (java.net InetSocketAddress)
           (java.nio ByteBuffer)
           (java.nio.channels FileChannel)
           (java.nio.charset StandardCharsets)
           (java.nio.file CopyOption Files LinkOption OpenOption Path StandardCopyOption StandardOpenOption)
           (java.nio.file.attribute FileAttribute)
           (java.security MessageDigest)
           (java.util.concurrent ExecutorService Executors)
           (java.util.concurrent.locks Condition ReentrantLock)))

(set! *warn-on-reflection* true)

(def ^:private manifest-magic (.getBytes "VSM1" StandardCharsets/US_ASCII))
(def ^:private manifest-header-len 12) ; magic (4) + version (8)
(def ^:private max-envelope-bytes 65536)
(def ^:private default-max-blob-bytes (* 512 1024 1024))
(def ^:private default-max-manifest-bytes (* 64 1024 1024))
(def ^:private max-long-poll-seconds 30)
(def ^:private edn-content-type "application/edn; charset=utf-8")
(def ^:private bin-content-type "application/octet-stream")

(def ^:private log-level-ranks {:debug 10 :info 20 :warn 30 :error 40})

(defrecord Ctx [^Path data-dir ^Path blobs-dir ^Path tmp-dir ^Path envelope-file ^Path manifest-file
                 ^long max-blob-bytes ^long max-manifest-bytes
                 ^ReentrantLock manifest-lock ^ReentrantLock envelope-lock ^ReentrantLock blob-lock
                 ^Condition manifest-changed cache log-level log-fn])

(defn- normalize-log-level [level]
  (let [k (cond
            (nil? level) :info
            (keyword? level) (keyword (str/lower-case (name level)))
            (string? level) (keyword (str/lower-case (str/trim level)))
            :else nil)]
    (when-not (contains? log-level-ranks k)
      (throw (util/ex "Log level must be one of debug, info, warn or error."
                      {:type :invalid-input :log-level level})))
    k))

(defn- log! [^Ctx ctx level ^String line]
  (when-let [f (:log-fn ctx)]
    (when (<= (long (get log-level-ranks (:log-level ctx) 20))
              (long (get log-level-ranks level 20)))
      (try (f level line) (catch Exception _)))))

(defn- default-log [level line]
  (binding [*out* *err*]
    (println (str "[" (util/utc-stamp (util/now-ms)) "Z] "
                  (str/upper-case (name level)) " " line))
    (flush)))

;; ---------------------------------------------------------------------------
;; On-disk stores
;; ---------------------------------------------------------------------------

(defn- pack-manifest ^bytes [^long version ^bytes payload]
  (let [buf (ByteBuffer/allocate (+ manifest-header-len (alength payload)))]
    (.put buf ^bytes manifest-magic)
    (.putLong buf version)
    (.put buf ^bytes payload)
    (.array buf)))

(defn- unpack-manifest [^bytes stored]
  (when (or (nil? stored) (< (alength ^bytes stored) manifest-header-len))
    (throw (util/ex "Stored manifest is corrupt (truncated header).")))
  (let [buf (ByteBuffer/wrap ^bytes stored)
        magic (byte-array 4)]
    (.get buf magic)
    (when-not (java.util.Arrays/equals ^bytes magic ^bytes manifest-magic)
      (throw (util/ex "Stored manifest is corrupt (bad magic).")))
    {:version (.getLong buf)
     :bytes (java.util.Arrays/copyOfRange ^bytes stored (int manifest-header-len) (alength ^bytes stored))}))

(defn- read-manifest-store [^Ctx ctx]
  (let [f (:manifest-file ctx)]
    (if (Files/isRegularFile f (into-array LinkOption []))
      (unpack-manifest (Files/readAllBytes f))
      {:version 0 :bytes (byte-array 0)})))

(defn- signal-manifest-change! [^Ctx ctx]
  (let [^ReentrantLock lock (:manifest-lock ctx)]
    (.lock lock)
    (try
      (.signalAll ^Condition (:manifest-changed ctx))
      (finally
        (.unlock lock)))))

(defn- write-manifest-store! [^Ctx ctx ^long version ^bytes payload]
  (util/atomic-write-bytes! (:manifest-file ctx) (pack-manifest version payload) "rw-------")
  (swap! (:cache ctx) assoc :manifest-version version)
  (signal-manifest-change! ctx))

(defn- read-envelope [^Ctx ctx]
  (let [f (:envelope-file ctx)]
    (when (Files/isRegularFile f (into-array LinkOption []))
      (util/read-edn-file f))))

(defn- verifier-bytes [envelope]
  (when envelope
    (try
      (let [b (crypto/b64-decode (:auth-verifier envelope))]
        (when (bytes? b) b))
      (catch Exception _ nil))))

(defn- envelope-cache [envelope]
  {:envelope envelope
   :verifier (verifier-bytes envelope)
   :initialized? (some? envelope)})

(defn- cached-envelope [^Ctx ctx]
  (:envelope @(:cache ctx)))

(defn- cached-initialized? [^Ctx ctx]
  (boolean (:initialized? @(:cache ctx))))

(defn- cached-verifier [^Ctx ctx]
  (:verifier @(:cache ctx)))

(defn- current-manifest-version ^long [^Ctx ctx]
  (let [v (long (:manifest-version @(:cache ctx)))]
    (if (neg? v)
      (let [loaded (long (:version (read-manifest-store ctx)))]
        (swap! (:cache ctx) assoc :manifest-version loaded)
        loaded)
      v)))

(defn- write-envelope! [^Ctx ctx envelope]
  (util/atomic-write-bytes! (:envelope-file ctx) (crypto/utf8 (str (pr-str envelope) "\n")) "rw-------")
  (swap! (:cache ctx) merge (envelope-cache envelope))
  ;; Password changes invalidate in-flight long polls; wake them so they
  ;; re-check authentication before receiving any further data.
  (signal-manifest-change! ctx))

;; ---------------------------------------------------------------------------
;; HTTP helpers
;; ---------------------------------------------------------------------------

(defn- set-common-headers! [^HttpExchange ex]
  (let [h (.getResponseHeaders ex)]
    (.set h "Cache-Control" "no-store")
    (.set h "X-Content-Type-Options" "nosniff")))

(defn- send-bytes! [^HttpExchange ex status ^String content-type ^bytes body]
  (set-common-headers! ex)
  (when content-type
    (.set (.getResponseHeaders ex) "Content-Type" ^String content-type))
  (let [n (if body (alength ^bytes body) 0)]
    (if (zero? n)
      (.sendResponseHeaders ex (int status) -1)
      (do (.sendResponseHeaders ex (int status) (long n))
          (with-open [os (.getResponseBody ex)]
            (.write os ^bytes body)))))
  (.setAttribute ex "blindmirror-status" (int status)))

(defn- send-edn! [^HttpExchange ex status data]
  (send-bytes! ex status edn-content-type (crypto/utf8 (pr-str data))))

(defn- send-file! [^HttpExchange ex status ^String content-type ^Path file]
  (set-common-headers! ex)
  (.set (.getResponseHeaders ex) "Content-Type" ^String content-type)
  (let [len (Files/size file)]
    (.sendResponseHeaders ex (int status) (long len))
    (with-open [os (.getResponseBody ex)]
      (Files/copy file os)))
  (.setAttribute ex "blindmirror-status" (int status)))

(defn- etag-value ^String [^long version]
  (str "\"" version "\""))

(defn- parse-etag-version [^String raw]
  (let [t (str/trim raw)
        t (if (str/starts-with? (str/lower-case t) "w/") (subs t 2) t)
        v (cond
            (and (>= (count t) 2)
                 (str/starts-with? t "\"")
                 (str/ends-with? t "\""))
            (subs t 1 (dec (count t)))

            :else t)]
    (when (re-matches #"[0-9]{1,18}" v)
      (try (Long/parseLong v) (catch Exception _ nil)))))

(defn- etag-matches? [header ^long version]
  (boolean
   (when (string? header)
     (some (fn [token]
             (let [t (str/trim token)]
               (or (= "*" t) (= (parse-etag-version t) version))))
           (str/split header #",")))))

(defn- query-param [^java.net.URI uri ^String key]
  (when-let [q (.getRawQuery uri)]
    (some (fn [part]
            (let [[k v] (str/split part #"=" 2)]
              (when (= key k)
                (or v ""))))
          (str/split q #"&"))))

(defn- request-wait-seconds [^HttpExchange ex]
  (if-let [s (query-param (.getRequestURI ex) "wait")]
    (let [n (try (Long/parseLong (str/trim s)) (catch Exception _ nil))]
      (when-not (and n (<= 0 (long n) max-long-poll-seconds))
        (throw (util/ex (str "Manifest wait must be between 0 and " max-long-poll-seconds " seconds.")
                        {:type :invalid-input})))
      (long n))
    0))

(defn- send-not-modified! [^HttpExchange ex ^long version]
  (set-common-headers! ex)
  (let [h (.getResponseHeaders ex)]
    (.set h "ETag" ^String (etag-value version))
    (.set h "X-Vault-Version" (str version)))
  (.sendResponseHeaders ex 304 -1)
  (.setAttribute ex "blindmirror-status" (int 304)))

(defn- read-manifest-channel-header [^FileChannel ch]
  (let [buf (ByteBuffer/allocate manifest-header-len)]
    (loop []
      (when (.hasRemaining buf)
        (when (neg? (.read ch buf))
          (throw (util/ex "Stored manifest is corrupt (truncated header).")))
        (recur)))
    (.flip buf)
    (let [magic (byte-array 4)]
      (.get buf magic)
      (when-not (java.util.Arrays/equals ^bytes magic ^bytes manifest-magic)
        (throw (util/ex "Stored manifest is corrupt (bad magic).")))
      {:version (.getLong buf)})))

(defn- send-manifest-file! [^Ctx ctx ^HttpExchange ex]
  (let [f (:manifest-file ctx)]
    (if-not (Files/isRegularFile f (into-array LinkOption []))
      (do
        (set-common-headers! ex)
        (let [h (.getResponseHeaders ex)]
          (.set h "Content-Type" ^String bin-content-type)
          (.set h "ETag" ^String (etag-value 0))
          (.set h "X-Vault-Version" "0"))
        (.sendResponseHeaders ex 200 -1)
        (.setAttribute ex "blindmirror-status" (int 200)))
      (with-open [ch (FileChannel/open f (into-array OpenOption [StandardOpenOption/READ]))]
        (let [{:keys [version]} (read-manifest-channel-header ch)
              size (.size ch)
              payload-len (- size manifest-header-len)]
          (set-common-headers! ex)
          (let [h (.getResponseHeaders ex)]
            (.set h "Content-Type" ^String bin-content-type)
            (.set h "ETag" ^String (etag-value version))
            (.set h "X-Vault-Version" (str version)))
          (.sendResponseHeaders ex 200 (long payload-len))
          (with-open [os (.getResponseBody ex)]
            (let [buf (ByteBuffer/allocate 65536)]
              (loop []
                (let [n (.read ch buf)]
                  (when (pos? n)
                    (let [arr (.array buf)]
                      (.flip buf)
                      (.write ^OutputStream os ^bytes arr (int 0) (int n))
                      (.clear buf))
                    (recur))))))
          (.setAttribute ex "blindmirror-status" (int 200)))))))

(defn- request-auth-key [^HttpExchange ex]
  (let [h (.getFirst (.getRequestHeaders ex) "X-Vault-Auth")]
    (when (and (string? h) (<= (count h) 256))
      (try (crypto/b64-decode h) (catch Exception _ nil)))))

(defn- authorized? [^Ctx ctx ^HttpExchange ex]
  (let [verifier (cached-verifier ctx)
        ak (request-auth-key ex)]
    (boolean (and verifier ak (crypto/auth-key-matches-verifier? verifier ak)))))

(defn- require-auth! [^Ctx ctx ^HttpExchange ex]
  (if (authorized? ctx ex)
    true
    (do (send-edn! ex 401 {:error "unauthorized"})
        false)))

(defn- read-body! [^HttpExchange ex ^long limit]
  (util/read-bytes-limited (.getRequestBody ex) limit))

(defn- stream-body-to-temp!
  "Stream the request body to a new temp file under tmp-dir, enforcing `limit`.
  Returns {:path Path :size long :sha256 hex}."
  [^HttpExchange ex ^Path tmp-dir ^long limit]
  (let [tmp (Files/createTempFile tmp-dir "upload-" ".part" (into-array FileAttribute []))
        md (MessageDigest/getInstance "SHA-256")
        buf (byte-array 65536)]
    (try
      (with-open [in (.getRequestBody ex)
                  out (Files/newOutputStream tmp (into-array OpenOption [StandardOpenOption/WRITE StandardOpenOption/TRUNCATE_EXISTING]))]
        (loop [total 0]
          (let [n (.read in buf)]
            (when (pos? n)
              (let [total (+ total n)]
                (when (> total limit)
                  (throw (util/ex (str "Blob exceeds the " limit " byte limit.")
                                  {:type :too-large :limit limit})))
                (.update md buf 0 n)
                (.write out buf 0 n)
                (recur total))))))
      {:path tmp :size (Files/size tmp) :sha256 (crypto/bytes->hex (.digest md))}
      (catch Throwable t
        (try (Files/deleteIfExists tmp) (catch Exception _))
        (throw t)))))

;; ---------------------------------------------------------------------------
;; Route handlers
;; ---------------------------------------------------------------------------

(defn- handle-get-envelope [^Ctx ctx ^HttpExchange ex]
  (if-let [env (cached-envelope ctx)]
    (send-edn! ex 200 env)
    (send-edn! ex 404 {:error "not-initialized"})))

(defn- handle-put-envelope [^Ctx ctx ^HttpExchange ex]
  (let [body (read-body! ex max-envelope-bytes)
        env (try
              (crypto/validate-envelope (util/read-edn (String. ^bytes body StandardCharsets/UTF_8)))
              (catch clojure.lang.ExceptionInfo e
                (if (#{:invalid-envelope :invalid-edn} (:type (ex-data e)))
                  (throw e)
                  (throw (util/ex "Envelope body is not valid EDN." {:type :invalid-edn})))))]
    (let [result (try
                   (.lock ^ReentrantLock (:envelope-lock ctx))
                   (let [existing (cached-envelope ctx)]
                     (cond
                       (and existing (not (authorized? ctx ex)))
                       {:status 401 :body {:error "unauthorized"}}

                       existing
                       (do (write-envelope! ctx env)
                           {:status 200 :body {:ok true}})

                       :else
                       (do (write-envelope! ctx env)
                           {:status 201 :body {:ok true :created true}})))
                   (finally
                     (.unlock ^ReentrantLock (:envelope-lock ctx))))]
      (send-edn! ex (:status result) (:body result)))))

(defn- await-manifest-change
  "Wait until the manifest version differs from `known` or `seconds` elapse.
  The manifest lock is held while checking and waiting, but released before
  any response is written.  Authentication is re-checked after every wake-up
  so a password change invalidates requests that were already waiting."
  [^Ctx ctx ^HttpExchange ex ^long known ^long seconds]
  (let [^ReentrantLock lock (:manifest-lock ctx)
        condition ^Condition (:manifest-changed ctx)
        deadline (+ (System/nanoTime) (* seconds 1000000000))]
    (.lock lock)
    (try
      (loop []
        (cond
          (not (authorized? ctx ex)) :unauthorized
          (not= known (current-manifest-version ctx)) :changed
          :else
          (let [remaining (- deadline (System/nanoTime))]
            (if (<= remaining 0)
              :unchanged
              (let [result (try
                             (.awaitNanos condition remaining)
                             :awake
                             (catch InterruptedException _
                               ::interrupted))]
                (if (= result ::interrupted)
                  (do
                    (.interrupt (Thread/currentThread))
                    :unchanged)
                  (recur)))))))
      (finally
        (.unlock lock)))))

(defn- handle-get-manifest [^Ctx ctx ^HttpExchange ex]
  (when (require-auth! ctx ex)
    (let [if-none-match (.getFirst (.getRequestHeaders ex) "If-None-Match")
          wait-seconds (request-wait-seconds ex)
          current (current-manifest-version ctx)]
      (if (etag-matches? if-none-match current)
        (let [outcome (if (pos? wait-seconds)
                        (await-manifest-change ctx ex current wait-seconds)
                        :unchanged)]
          (case outcome
            :unauthorized (send-edn! ex 401 {:error "unauthorized"})
            :unchanged (send-not-modified! ex current)
            :changed (send-manifest-file! ctx ex)))
        (send-manifest-file! ctx ex)))))

(defn- handle-put-manifest [^Ctx ctx ^HttpExchange ex]
  (when (require-auth! ctx ex)
    (let [if-match (some-> (.getFirst (.getRequestHeaders ex) "If-Match") str/trim)]
      (when-not (and if-match (re-matches #"[0-9]{1,18}" if-match))
        (throw (util/ex "PUT /api/v1/manifest requires a numeric If-Match version." {:type :invalid-input})))
      (let [base (Long/parseLong if-match)
            payload (read-body! ex (:max-manifest-bytes ctx))]
        (when (zero? (alength ^bytes payload))
          (throw (util/ex "Manifest body must not be empty." {:type :invalid-input})))
        (let [result (try
                       (.lock ^ReentrantLock (:manifest-lock ctx))
                       (let [current (current-manifest-version ctx)]
                         (if (not= current base)
                           {:status 409 :version current :body {:error "version-conflict" :version current}}
                           (let [new-version (inc base)]
                             (write-manifest-store! ctx new-version payload)
                             {:status 200 :version new-version :body {:ok true :version new-version}})))
                       (finally
                         (.unlock ^ReentrantLock (:manifest-lock ctx))))]
          (.set (.getResponseHeaders ex) "X-Vault-Version" (str (or (:version result) 0)))
          (send-edn! ex (:status result) (:body result)))))))

(defn- handle-get-blob [^Ctx ctx ^HttpExchange ex blob-id]
  (when (require-auth! ctx ex)
    (when-not (util/validate-id blob-id)
      (throw (util/ex "Invalid blob id." {:type :invalid-input})))
    (let [file (.resolve ^Path (:blobs-dir ctx) (str blob-id ".bin"))]
      (if (Files/isRegularFile file (into-array LinkOption []))
        (send-file! ex 200 bin-content-type file)
        (send-edn! ex 404 {:error "blob-not-found"})))))

(defn- handle-put-blob [^Ctx ctx ^HttpExchange ex blob-id]
  (when (require-auth! ctx ex)
    (when-not (util/validate-id blob-id)
      (throw (util/ex "Invalid blob id." {:type :invalid-input})))
    (let [{:keys [^Path path ^long size sha256]} (stream-body-to-temp! ex (:tmp-dir ctx) (:max-blob-bytes ctx))]
      (try
        (when (zero? size)
          (throw (util/ex "Blob body must not be empty." {:type :invalid-input})))
        (let [result (try
                       (.lock ^ReentrantLock (:blob-lock ctx))
                       (let [target (.resolve ^Path (:blobs-dir ctx) (str blob-id ".bin"))]
                         (if (Files/isRegularFile target (into-array LinkOption []))
                           (if (and (= size (Files/size target))
                                    (= sha256 (util/sha256-file target)))
                             {:status 200 :body {:ok true :existing true}}
                             {:status 409 :body {:error "blob-conflict"}})
                           (do (Files/move path target (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE]))
                               {:status 201 :body {:ok true}})))
                       (finally
                         (.unlock ^ReentrantLock (:blob-lock ctx))))]
          (send-edn! ex (:status result) (:body result)))
        (finally
          (try (Files/deleteIfExists path) (catch Exception _)))))))

(defn- route [^Ctx ctx ^HttpExchange ex]
  (let [method (.getRequestMethod ex)
        path (.getPath (.getRequestURI ex))
        prefix "/api/v1/blobs/"]
    (cond
      (and (= method "GET") (= path "/healthz"))
      (send-edn! ex 200 {:ok true})

      (and (= method "GET") (= path "/api/v1/info"))
      (send-edn! ex 200 {:name util/app-name
                         :version util/app-version
                         :initialized (cached-initialized? ctx)})

      (and (= method "GET") (= path "/api/v1/envelope"))
      (handle-get-envelope ctx ex)

      (and (= method "PUT") (= path "/api/v1/envelope"))
      (handle-put-envelope ctx ex)

      (and (= method "GET") (= path "/api/v1/manifest"))
      (handle-get-manifest ctx ex)

      (and (= method "PUT") (= path "/api/v1/manifest"))
      (handle-put-manifest ctx ex)

      (and (str/starts-with? path prefix)
           (not (str/includes? (subs path (count prefix)) "/")))
      (let [blob-id (subs path (count prefix))]
        (case method
          "GET" (handle-get-blob ctx ex blob-id)
          "PUT" (handle-put-blob ctx ex blob-id)
          (send-edn! ex 405 {:error "method-not-allowed"})))

      :else
      (send-edn! ex 404 {:error "not-found"}))))

(defn- access-log-level [method path status]
  (let [status (when (number? status) (long status))]
    (cond
      (and status (>= status 500)) :error
      (and status (>= status 400)) :warn
      (and (= method "GET")
           (or (= status 304)
               (= path "/healthz")
               (= path "/api/v1/info")))
      :debug
      :else :info)))

(defn- handle-request [^Ctx ctx ^HttpExchange ex]
  (let [method (.getRequestMethod ex)
        path (.getPath (.getRequestURI ex))]
    (try
      (route ctx ex)
      (catch clojure.lang.ExceptionInfo e
        (let [t (:type (ex-data e))]
          (log! ctx :warn (str "request error: " method " " path " - " (.getMessage e)))
          (try
            (cond
              (= t :too-large) (send-edn! ex 413 {:error "too-large"})
              (#{:invalid-input :invalid-envelope :invalid-edn} t) (send-edn! ex 400 {:error (name t)})
              :else (send-edn! ex 500 {:error "internal-error"}))
            (catch Exception _ nil))))
      (catch Throwable t
        (log! ctx :error (str "internal error: " method " " path " - " t))
        (try (send-edn! ex 500 {:error "internal-error"}) (catch Exception _ nil)))
      (finally
        (let [status (.getAttribute ex "blindmirror-status")]
          (try (.close ex) (catch Exception _))
          (log! ctx (access-log-level method path status)
                (str method " " path " -> " (or status "?"))))))))

(defn- make-handler [^Ctx ctx]
  (reify HttpHandler
    (handle [_ ex] (handle-request ctx ex))))

;; ---------------------------------------------------------------------------
;; Lifecycle
;; ---------------------------------------------------------------------------

(defn start-server
  "Start a blindmirror server.  Options:
    :data-dir          required directory for persistent server state
    :host              bind address (default 127.0.0.1)
    :port              TCP port, 0 picks a free port (default 8787)
    :max-blob-bytes    limit for one encrypted blob (default 512 MiB)
    :max-manifest-bytes limit for the encrypted manifest (default 64 MiB)
    :log-level         :debug, :info (default), :warn or :error
    :log-fn            optional (fn [line]); defaults to timestamped stderr output

  Returns a map with :port, :host, :server, :ctx, :executor and :stop."
  [{:keys [data-dir host port max-blob-bytes max-manifest-bytes log-level log-fn]
    :or {host "127.0.0.1" port 8787
         max-blob-bytes default-max-blob-bytes
         max-manifest-bytes default-max-manifest-bytes}}]
  (when-not data-dir
    (throw (util/ex "Server requires :data-dir." {:type :invalid-input})))
  (let [log-level (normalize-log-level log-level)
        data-path (-> (java.nio.file.Paths/get (str data-dir) (into-array String []))
                      .toAbsolutePath .normalize)
        _ (util/ensure-dir! data-path)
        blobs-dir (util/ensure-dir! (.resolve data-path "blobs"))
        tmp-dir (util/ensure-dir! (.resolve data-path "tmp"))
        manifest-lock (ReentrantLock.)
        manifest-changed (.newCondition manifest-lock)
        cache (atom {:envelope nil :verifier nil :initialized? false :manifest-version 0})
        logger (if log-fn
                 (fn [_level line] (log-fn line))
                 default-log)
        ctx (->Ctx data-path blobs-dir tmp-dir
                   (.resolve data-path "envelope.edn")
                   (.resolve data-path "manifest.vsm")
                   (long max-blob-bytes) (long max-manifest-bytes)
                   manifest-lock (ReentrantLock.) (ReentrantLock.)
                   manifest-changed cache log-level logger)
        _ (let [env (read-envelope ctx)
                manifest-version (try
                                   (long (:version (read-manifest-store ctx)))
                                   (catch Exception _
                                     -1))]
            (reset! cache (assoc (envelope-cache env) :manifest-version manifest-version)))
        http-server (HttpServer/create (InetSocketAddress. ^String host (int port)) 0)
        executor (Executors/newVirtualThreadPerTaskExecutor)
        stopped (atom false)
        stop! (fn []
                (when (compare-and-set! stopped false true)
                  (signal-manifest-change! ctx)
                  (.stop ^HttpServer http-server 0)
                  (.shutdownNow ^ExecutorService executor)
                  (log! ctx :info "blindmirror server stopped")))]
    (.createContext http-server "/" (make-handler ctx))
    (.setExecutor http-server executor)
    (.start http-server)
    (let [actual-port (.getPort (.getAddress http-server))]
      (log! ctx :info (format "blindmirror server listening on http://%s:%d (data: %s)" host actual-port data-path))
      {:server http-server
       :ctx ctx
       :executor executor
       :host host
       :port actual-port
       :data-dir data-path
       :stop stop!})))

(defn serve-blocking
  "Start the server and block until the JVM receives a shutdown signal."
  [opts]
  (let [{:keys [stop]} (start-server opts)
        latch (promise)
        hook (Thread. ^Runnable (fn []
                                  (try (stop) (finally (deliver latch true)))))]
    (.addShutdownHook (Runtime/getRuntime) hook)
    @latch))
