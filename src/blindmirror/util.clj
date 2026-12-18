(ns blindmirror.util
  "Small, dependency-free helpers shared by the server, client and CLI."
  (:require [clojure.edn :as edn]
            [clojure.string :as str])
  (:import (java.io ByteArrayOutputStream File)
           (java.net URI)
           (java.nio ByteBuffer)
           (java.nio.channels FileChannel)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files LinkOption OpenOption Path Paths StandardCopyOption StandardOpenOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.security MessageDigest)
           (java.time Instant ZoneOffset)
           (java.time.format DateTimeFormatter)
           (java.util UUID)))

(set! *warn-on-reflection* true)

(def app-name "blindmirror")
(def app-version "0.1.0")

(defn ex
  "Build an ex-info with a machine-readable :type keyword."
  ([type message] (ex-info message {:type type}))
  ([type message data] (ex-info message (assoc data :type type))))

(defn read-edn
  "Read EDN from a string without evaluating anything.  Tagged literals are
  rejected rather than dispatched to arbitrary readers."
  [s]
  (edn/read-string {:default (fn [tag _] (throw (ex-info (str "Unsupported EDN tag: " tag)
                                                        {:type :invalid-edn :tag tag})))}
                   s))

(defn read-edn-file [^Path p]
  (read-edn (String. (Files/readAllBytes p) StandardCharsets/UTF_8)))

(defn- posix-attrs [perms]
  (try
    (into-array FileAttribute [(PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString perms))])
    (catch UnsupportedOperationException _
      (into-array FileAttribute []))))

(defn ensure-dir!
  "Create a directory (and parents).  Newly created directories get mode 0700
  where the filesystem supports POSIX permissions."
  [^Path dir]
  (when-not (Files/isDirectory dir (into-array LinkOption []))
    (Files/createDirectories dir (posix-attrs "rwx------")))
  dir)

(defn atomic-write-bytes!
  "Atomically replace `target` with `data` (write temp file, fsync, rename).
  When :perm is supplied (e.g. \"rw-------\") it is applied to the temp file
  before the rename."
  ([^Path target ^bytes data] (atomic-write-bytes! target data nil))
  ([^Path target ^bytes data perm]
   (let [parent (.getParent (.toAbsolutePath target))]
     (ensure-dir! parent)
     (let [tmp (Files/createTempFile parent ".blindmirror-" ".tmp"
                                     (if perm (posix-attrs perm) (into-array FileAttribute [])))]
       (try
         (with-open [ch (FileChannel/open tmp (into-array OpenOption [StandardOpenOption/WRITE StandardOpenOption/TRUNCATE_EXISTING]))]
           (let [buf (ByteBuffer/wrap data)]
             (while (.hasRemaining buf)
               (.write ch buf)))
           (.force ch true))
         (Files/move tmp target (into-array java.nio.file.CopyOption [StandardCopyOption/ATOMIC_MOVE StandardCopyOption/REPLACE_EXISTING]))
         (catch Throwable t
           (try (Files/deleteIfExists tmp) (catch Exception _))
           (throw t)))))))

(defn read-bytes-limited
  "Read an InputStream fully, failing with {:type :too-large} after `limit` bytes."
  ^bytes [^java.io.InputStream in ^long limit]
  (let [out (ByteArrayOutputStream.)
        buf (byte-array 16384)]
    (loop [total 0]
      (let [n (.read in buf)]
        (if (neg? n)
          (.toByteArray out)
          (let [total (+ total n)]
            (when (> total limit)
              (throw (ex (str "Request body exceeds the " limit " byte limit.") {:type :too-large :limit limit})))
            (.write out buf 0 n)
            (recur total)))))))

(defn sha256-bytes
  "Raw SHA-256 digest."
  ^bytes [^bytes b]
  (.digest (MessageDigest/getInstance "SHA-256") b))

(defn sha256-hex-bytes
  ^String [^bytes b]
  (apply str (map #(format "%02x" (bit-and (int %) 0xff)) (sha256-bytes b))))

(defn sha256-file
  "Streaming SHA-256 of a file, returned as lowercase hex."
  ^String [^Path path]
  (let [md (MessageDigest/getInstance "SHA-256")
        buf (byte-array 65536)]
    (with-open [in (Files/newInputStream path (into-array OpenOption []))]
      (loop []
        (let [n (.read in buf)]
          (when (pos? n)
            (.update md buf 0 n)
            (recur)))))
    (apply str (map #(format "%02x" (bit-and (int %) 0xff)) (.digest md)))))

(defn now-ms ^long [] (System/currentTimeMillis))

(def ^DateTimeFormatter compact-utc
  (.withZone (DateTimeFormatter/ofPattern "yyyyMMdd-HHmmss") ZoneOffset/UTC))

(defn utc-stamp [^long ms]
  (.format compact-utc (Instant/ofEpochMilli ms)))

(defn uuid-str [] (str (UUID/randomUUID)))

(defn validate-id
  "Server-safe opaque identifier (blob ids).  Returns true when valid."
  [id]
  (boolean (and (string? id) (re-matches #"[A-Za-z0-9][A-Za-z0-9_-]{0,63}" id))))

(defn- split-segments [s]
  (str/split s #"/" -1))

(defn rel-path?
  "True for a safe, portable manifest path: forward-slash separated, relative,
  no empty/./.. segments, and not inside the reserved .blindmirror directory."
  [s]
  (boolean
   (and (string? s)
        (not (str/blank? s))
        (not (str/starts-with? s "/"))
        (not (str/ends-with? s "/"))
        (not (str/includes? s "\\"))
        (not (some #(= \u0000 %) s))
        (let [segs (split-segments s)]
          (and (seq segs)
               (every? #(and (not= "" %) (not= "." %) (not= ".." %)) segs)
               (not= ".blindmirror" (first segs)))))))

(defn manifest-entry-valid?
  "Validate an alive or tombstone manifest entry."
  [entry]
  (and (map? entry)
       (boolean? (:deleted entry))
       (integer? (:updated-at entry))
       (string? (:device entry))
       (if (:deleted entry)
         true
         (and (validate-id (:blob-id entry))
              (string? (:sha256 entry))
              (boolean (re-matches #"[0-9a-f]{64}" (:sha256 entry)))
              (integer? (:size entry))
              (<= 0 (long (:size entry)))
              (integer? (:mtime entry))))))

(defn validate-manifest!
  "Validate the decrypted manifest structure.  Returns the manifest."
  [manifest]
  (let [bad #(throw (ex (str "Invalid manifest: " %) {:type :invalid-manifest}))
        entries (:entries manifest)]
    (when-not (map? manifest) (bad "not a map"))
    (when-not (= 1 (:format manifest)) (bad "unsupported format"))
    (when-not (string? (:vault-id manifest)) (bad "missing vault-id"))
    (when-not (map? entries) (bad "entries is not a map"))
    (doseq [[path entry] entries]
      (when-not (rel-path? path) (bad (str "unsafe path " (pr-str path))))
      (when-not (manifest-entry-valid? entry)
        (bad (str "invalid entry for " (pr-str path)))))
    manifest))

(defn normalize-server-url
  "Validate and normalize a server base URL (no trailing slash)."
  [s]
  (when-not (string? s) (throw (ex "Missing --server URL." {:type :invalid-input})))
  (let [trimmed (str/trim s)
        ^URI uri (try (URI. trimmed) (catch Exception _ nil))]
    (when-not (and uri (#{"http" "https"} (.getScheme uri)) (.getHost uri))
      (throw (ex (str "Invalid server URL: " (pr-str s)) {:type :invalid-input})))
    (str/replace trimmed #"/+$" "")))

(defn parse-long-opt
  "Parse an integer option, throwing a friendly error."
  [v opt-name]
  (let [n (cond
            (integer? v) v
            (string? v) (try (Long/parseLong (str/trim v)) (catch Exception _ nil))
            :else nil)]
    (when-not (integer? n)
      (throw (ex (str opt-name " must be an integer, got " (pr-str v)) {:type :invalid-input})))
    n))

(defn parse-options
  "Parse command-line options according to `spec`, a map of option name (with
  leading --) to keyword.  All options take a value.  Bare --help/-h is
  returned as :help.  Supports both --opt value and --opt=value."
  [args spec]
  (loop [args (seq args) opts {}]
    (if-not args
      opts
      (let [arg (first args)
            more (next args)]
        (cond
          (or (= arg "--help") (= arg "-h")) (assoc opts :help true)
          (str/starts-with? arg "--")
          (let [[k v] (if (str/includes? arg "=")
                        (let [[k v] (str/split arg #"=" 2)] [k v])
                        [arg (first more)])
                key (get spec k)]
            (when-not key
              (throw (ex (str "Unknown option: " k) {:type :usage})))
            (when (nil? v)
              (throw (ex (str "Option " k " requires a value.") {:type :usage})))
            (recur (if (str/includes? arg "=") more (next more)) (assoc opts key v)))
          :else
          (throw (ex (str "Unexpected argument: " arg) {:type :usage})))))))

(defn required-opt
  [opts k opt-name]
  (let [v (get opts k)]
    (when (or (nil? v) (and (string? v) (str/blank? v)))
      (throw (ex (str "Missing required option " opt-name) {:type :usage})))
    v))

(defn read-password-line
  "Prompt for a password without echo when a console is available.  Falls back
  to reading one line from stdin in non-interactive environments."
  [prompt]
  (if-let [console (System/console)]
    (let [chars (.readPassword console "%s" (into-array Object [prompt]))]
      (if chars (String. chars) ""))
    (do
      (print prompt) (flush)
      (or (read-line) ""))))

(defn local-path
  "Resolve a manifest-style relative path under root, rejecting unsafe values."
  ^Path [^Path root ^String rel]
  (when-not (rel-path? rel)
    (throw (ex (str "Unsafe relative path: " (pr-str rel)) {:type :unsafe-path})))
  (let [p (.normalize (.resolve root rel))]
    (when-not (.startsWith p root)
      (throw (ex (str "Path escapes the sync directory: " (pr-str rel)) {:type :unsafe-path})))
    ;; Refuse to traverse symlinked directories inside the sync root.
    (loop [cur root, segs (butlast (split-segments rel))]
      (if-let [seg (first segs)]
        (let [nxt (.resolve ^Path cur ^String seg)]
          (when (Files/isSymbolicLink nxt)
            (throw (ex (str "Refusing to follow symlink in path: " (pr-str rel)) {:type :unsafe-path})))
          (recur nxt (next segs)))
        p))))

(defn delete-empty-parents!
  "Remove empty directories from the parent of `path` up to (but excluding) root."
  [^Path root ^Path path]
  (let [root (-> root .toAbsolutePath .normalize)]
    (loop [d (.getParent (.toAbsolutePath (.normalize path)))]
      (when (and d
                 (.startsWith ^Path d root)
                 (not= d root))
        (let [deleted? (try
                         (Files/deleteIfExists d)
                         (catch java.nio.file.DirectoryNotEmptyException _ false)
                         (catch Exception _ false))]
          (when deleted?
            (recur (.getParent ^Path d))))))))
