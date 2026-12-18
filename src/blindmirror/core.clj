(ns blindmirror.core
  "Command-line entry point for blindmirror.

  Commands: server, init, sync, change-password, version, help."
  (:require [clojure.string :as str]
            [blindmirror.crypto :as crypto]
            [blindmirror.remote :as remote]
            [blindmirror.server :as server]
            [blindmirror.sync :as sync]
            [blindmirror.util :as util])
  (:import (java.util.concurrent LinkedBlockingQueue TimeUnit))
  (:gen-class))

(set! *warn-on-reflection* true)

(def ^:private server-opts
  {"--data-dir" :data-dir
   "--host" :host
   "--port" :port
   "--max-blob-mb" :max-blob-mb
   "--max-manifest-mb" :max-manifest-mb
   "--log-level" :log-level})

(def ^:private init-opts
  {"--server" :server
   "--password" :password
   "--password-file" :password-file
   "--kdf-iterations" :kdf-iterations})

(def ^:private sync-opts
  {"--server" :server
   "--dir" :dir
   "--password" :password
   "--password-file" :password-file
   "--conflict" :conflict
   "--interval" :interval
   "--max-attempts" :max-attempts})

(def ^:private change-password-opts
  {"--server" :server
   "--password" :password
   "--old-password" :old-password
   "--old-password-file" :old-password-file
   "--new-password" :new-password
   "--new-password-file" :new-password-file
   "--kdf-iterations" :kdf-iterations})

(defn print-usage [out]
  (binding [*out* out]
    (println "blindmirror - encrypted file synchronisation")
    (println)
    (println "Usage: blindmirror <command> [options]")
    (println)
    (println "Commands:")
    (println "  server           Run a vault server")
    (println "      --data-dir DIR            server storage directory (required)")
    (println "      [--host HOST]             bind address (default 127.0.0.1)")
    (println "      [--port PORT]             TCP port (default 8787, 0 = auto)")
    (println "      [--max-blob-mb N]         per-blob upload limit (default 512)")
    (println "      [--max-manifest-mb N]     manifest upload limit (default 64)")
    (println "      [--log-level LEVEL]       debug | info (default) | warn | error")
    (println "                                no-change polls and health checks log only at debug")
    (println)
    (println "  init             Create a new encrypted vault on the server")
    (println "      --server URL              server base URL (required)")
    (println "      Password: --password PW | --password-file FILE | BLINDMIRROR_PASSWORD | prompt")
    (println "      [--kdf-iterations N]      PBKDF2 iterations (default 600000)")
    (println)
    (println "  sync             Synchronise one directory with the vault")
    (println "      --server URL              server base URL (required)")
    (println "      --dir DIR                 local directory (required)")
    (println "      Password: --password PW | --password-file FILE | BLINDMIRROR_PASSWORD | prompt")
    (println "      [--conflict POLICY]       keep-both (default) | local | remote")
    (println "      [--interval SECONDS]      keep syncing every N seconds")
    (println "      [--max-attempts N]        retries for concurrent updates (default 20)")
    (println)
    (println "  change-password  Re-wrap the vault key under a new password")
    (println "      --server URL              server base URL (required)")
    (println "      Old password: --old-password PW | --old-password-file FILE | --password | BLINDMIRROR_PASSWORD | prompt")
    (println "      New password: --new-password PW | --new-password-file FILE | BLINDMIRROR_NEW_PASSWORD | prompt")
    (println "      [--kdf-iterations N]      PBKDF2 iterations for the new envelope")
    (println)
    (println "  version          Print the version")
    (println "  help             Show this help")
    (println)
    (println "Prefer a password file, environment variable, or interactive prompt over --password,")
    (println "which can be visible in the process list.")))

(defn- secret-file-value [path]
  (let [s (try (slurp (str path))
               (catch Exception e
                 (throw (util/ex :invalid-input (str "Could not read secret file " (pr-str path) ": " (.getMessage e))))))]
    (str/replace s #"\r?\n\z" "")))

(defn- resolve-secret
  "Resolve a secret from an explicit option, a secret file, an environment
  variable, or an interactive prompt.  `sources` is a seq of [:opt key],
  [:file key] or [:env \"NAME\"] tried in order.  When prompting with
  `confirm?`, the secret is requested twice."
  [opts sources {:keys [prompt confirm? label]}]
  (let [found (some (fn [[kind k]]
                      (case kind
                        :opt (when (contains? opts k) (get opts k))
                        :file (when (contains? opts k) (secret-file-value (get opts k)))
                        :env (System/getenv k)
                        nil))
                    sources)]
    (cond
      (some? found)
      (do (when (str/blank? (str found))
            (throw (util/ex :invalid-input (str label " must not be empty."))))
          (str found))

      :else
      (let [p (util/read-password-line prompt)]
        (when (str/blank? p)
          (throw (util/ex :invalid-input (str label " must not be empty."))))
        (when confirm?
          (let [again (util/read-password-line (str "Confirm " (str/lower-case (str label)) ": "))]
            (when-not (= p again)
              (throw (util/ex :invalid-input "Passwords do not match.")))))
        p))))

(defn- sync-password [opts]
  (resolve-secret opts [[:opt :password] [:file :password-file] [:env "BLINDMIRROR_PASSWORD"]]
                  {:prompt "Vault password: " :label "Password"}))

(defn- init-password [opts]
  (resolve-secret opts [[:opt :password] [:file :password-file] [:env "BLINDMIRROR_PASSWORD"]]
                  {:prompt "New vault password: " :confirm? true :label "Password"}))

(defn- old-password [opts]
  (resolve-secret opts [[:opt :old-password] [:file :old-password-file] [:opt :password] [:env "BLINDMIRROR_PASSWORD"]]
                  {:prompt "Current vault password: " :label "Old password"}))

(defn- new-password [opts]
  (resolve-secret opts [[:opt :new-password] [:file :new-password-file] [:env "BLINDMIRROR_NEW_PASSWORD"]]
                  {:prompt "New vault password: " :confirm? true :label "New password"}))

(defn- parse-iterations [opts default]
  (let [n (if (contains? opts :kdf-iterations)
            (util/parse-long-opt (:kdf-iterations opts) "--kdf-iterations")
            (long default))]
    (when-not (<= crypto/min-kdf-iterations n crypto/max-kdf-iterations)
      (throw (util/ex :invalid-input
                      (str "--kdf-iterations must be between " crypto/min-kdf-iterations
                           " and " crypto/max-kdf-iterations "."))))
    n))

(defn- parse-positive-int [v opt-name]
  (let [n (util/parse-long-opt v opt-name)]
    (when (< n 1)
      (throw (util/ex :invalid-input (str opt-name " must be at least 1."))))
    n))

(defn- parse-port [v]
  (let [n (util/parse-long-opt v "--port")]
    (when-not (<= 0 n 65535)
      (throw (util/ex :invalid-input "--port must be between 0 and 65535.")))
    n))

(defn- parse-log-level [v]
  (let [s (str/lower-case (str/trim (str v)))]
    (when-not (#{"debug" "info" "warn" "error"} s)
      (throw (util/ex :invalid-input
                      (str "--log-level must be one of debug, info, warn or error; got " (pr-str v)))))
    (keyword s)))

(defn- parse-conflict-policy [v]
  (let [s (or v "keep-both")
        k (keyword s)]
    (when-not (contains? sync/conflict-policies k)
      (throw (util/ex :invalid-input (str "--conflict must be one of keep-both, local or remote; got " (pr-str s)))))
    k))

(defn- cmd-server [opts]
  (if (:help opts)
    (do (print-usage *out*) 0)
    (let [data-dir (util/required-opt opts :data-dir "--data-dir")
          host (or (:host opts) "127.0.0.1")
          port (if (contains? opts :port) (parse-port (:port opts)) 8787)
          blob-mb (if (contains? opts :max-blob-mb) (parse-positive-int (:max-blob-mb opts) "--max-blob-mb") 512)
          manifest-mb (if (contains? opts :max-manifest-mb) (parse-positive-int (:max-manifest-mb opts) "--max-manifest-mb") 64)
          log-level (if (contains? opts :log-level) (parse-log-level (:log-level opts)) :info)]
      (server/serve-blocking {:data-dir data-dir
                              :host host
                              :port port
                              :max-blob-bytes (* blob-mb 1024 1024)
                              :max-manifest-bytes (* manifest-mb 1024 1024)
                              :log-level log-level})
      0)))

(defn- cmd-init [opts]
  (if (:help opts)
    (do (print-usage *out*) 0)
    (let [server-url (util/normalize-server-url (util/required-opt opts :server "--server"))
          password (init-password opts)
          iterations (parse-iterations opts crypto/default-kdf-iterations)
          result (sync/init-vault! server-url password {:iterations iterations})]
      (println (format "Initialised vault %s at %s (PBKDF2-HMAC-SHA256, %d iterations)."
                       (:vault-id result) server-url (:iterations result)))
      0)))

(declare friendly-error)

(defn- print-sync-result [{:keys [version stats events attempts]}]
  (println (format "Sync complete (vault version %d%s)."
                   (long version)
                   (if (> (long (or attempts 1)) 1) (format ", %d attempts" attempts) "")))
  (println (format "  uploaded %d, downloaded %d, deleted locally %d, pushed deletions %d, conflicts %d (copies kept %d)"
                   (:uploaded stats) (:downloaded stats) (:deleted-local stats)
                   (:pushed-deletes stats) (:conflicts stats) (:conflict-copies stats)))
  (doseq [event events]
    (println (str "  note: " event))))

(defn- debug-enabled? []
  (boolean (System/getenv "BLINDMIRROR_DEBUG")))

(defn- sync-changed? [{:keys [stats events]}]
  (boolean (or (seq events) (some pos? (vals stats)))))

(def ^:private fatal-watch-error-types
  #{:unauthorized :invalid-password :vault-mismatch :manifest-rollback
    :manifest-corrupt :not-initialized})
(def ^:private remote-watch-wait-seconds 25)
(def ^:private remote-watch-retry-ms 5000)

(defn- sync-options [opts]
  (let [server-url (util/normalize-server-url (util/required-opt opts :server "--server"))
        dir (util/required-opt opts :dir "--dir")
        policy (parse-conflict-policy (:conflict opts))
        max-attempts (if (contains? opts :max-attempts)
                       (parse-positive-int (:max-attempts opts) "--max-attempts")
                       20)]
    (when (str/blank? (str dir))
      (throw (util/ex :invalid-input "--dir must not be empty.")))
    {:server-url server-url
     :dir dir
     :conflict-policy policy
     :max-attempts max-attempts
     :log-fn (when (debug-enabled?)
               (fn [line] (binding [*out* *err*] (println line) (flush))))}))

(defn- run-sync-once! [opts]
  (let [options (sync-options opts)
        result (sync/sync-once (assoc options :password (:password opts)))]
    (print-sync-result result)
    0))

(defn- fatal-watch-error? [t]
  (contains? fatal-watch-error-types (:type (ex-data t))))

(defn- print-watch-error [t]
  (binding [*out* *err*]
    (println (format "[%s] sync failed: %s" (util/utc-stamp (util/now-ms)) (friendly-error t)))
    (flush)))

(defn- start-remote-watcher!
  "Start a virtual thread that long-polls the manifest version.  It enqueues
  :changed when another client commits a version this process has not synced,
  or :fatal when authentication or vault integrity fails."
  [conn ^LinkedBlockingQueue events watch-version synced-version watch-active?]
  (let [stop? (atom false)
        auth-key (:auth-key conn)
        runnable
        (reify Runnable
          (run [_]
            (loop []
              (when-not @stop?
                (if-let [known @watch-version]
                  (let [known (long known)
                        started (System/nanoTime)
                        outcome (try
                                  {:manifest (remote/get-manifest
                                              (:remote conn) auth-key
                                              {:known-version known
                                               :wait-seconds remote-watch-wait-seconds})}
                                  (catch Throwable t {:error t}))]
                    (cond
                      @stop? nil

                      (:error outcome)
                      (let [t (:error outcome)]
                        (if (fatal-watch-error? t)
                          (.offer events {:type :fatal :error t})
                          (do
                            (reset! watch-active? false)
                            (try
                              (Thread/sleep (long remote-watch-retry-ms))
                              (catch InterruptedException _ nil))
                            (recur))))

                      (:not-modified (:manifest outcome))
                      (let [elapsed-ms (quot (- (System/nanoTime) (long started)) 1000000)]
                        (if (< elapsed-ms 1000)
                          ;; The server answered 304 immediately, so it is not
                          ;; honoring the wait parameter.  Fall back to the
                          ;; regular interval sync instead of spinning.
                          (do (reset! watch-active? false) nil)
                          (do (reset! watch-active? true) (recur))))

                      :else
                      (let [new-version (long (:version (:manifest outcome)))]
                        (if (= new-version known)
                          ;; A server that ignores If-None-Match returns 200 with
                          ;; the same version.  Stop long-polling and let the
                          ;; interval loop handle compatibility mode.
                          (do (reset! watch-active? false) nil)
                          (do
                            (reset! watch-version new-version)
                            (when (not= new-version (long (or @synced-version -1)))
                              (.offer events {:type :changed}))
                            (recur))))))
                  (do
                    (try (Thread/sleep 100) (catch InterruptedException _ nil))
                    (recur)))))))
        thread (-> (Thread/ofVirtual)
                   (.name "blindmirror-remote-watch")
                   (.unstarted runnable))]
    (.start thread)
    (fn []
      (reset! stop? true)
      (.interrupt thread))))

(defn- watch-sync-attempt!
  [conn base-options synced-version watch-version skip-remote-if-unchanged?]
  (try
    (let [result (sync/sync-with-connection
                  conn (assoc base-options
                              :skip-when-locally-unchanged skip-remote-if-unchanged?))
          v (long (:version result))]
      (reset! synced-version v)
      (swap! watch-version (fn [cur] (if cur (max (long cur) v) v)))
      (when (or (debug-enabled?) (sync-changed? result))
        (print-sync-result result))
      true)
    (catch Throwable t
      (if (fatal-watch-error? t)
        (throw t)
        (do (print-watch-error t) false)))))

(defn- run-watch! [opts interval]
  (let [base-options (sync-options opts)
        conn (sync/connect (:server-url base-options) (:password opts))
        events (LinkedBlockingQueue.)
        synced-version (atom nil)
        watch-version (atom nil)
        watch-active? (atom false)
        stop-watcher! (start-remote-watcher! conn events watch-version synced-version watch-active?)]
    (try
      (loop [first? true]
        (let [event (if first?
                      {:type :sync}
                      (try
                        (.poll events (long interval) TimeUnit/SECONDS)
                        (catch InterruptedException _ ::interrupted)))]
          (cond
            (= event ::interrupted)
            nil

            (nil? event)
            (do
              (watch-sync-attempt! conn base-options synced-version watch-version
                                   (boolean @watch-active?))
              (recur false))

            (= :fatal (:type event))
            (throw (:error event))

            :else
            (do
              (watch-sync-attempt! conn base-options synced-version watch-version false)
              (recur false)))))
      (finally
        (stop-watcher!)))
    0))

(defn- cmd-sync [opts]
  (if (:help opts)
    (do (print-usage *out*) 0)
    (let [interval (when (contains? opts :interval)
                     (parse-positive-int (:interval opts) "--interval"))
          password (sync-password opts)
          ;; Resolve the secret once so watch mode never prompts repeatedly.
          opts (-> opts (assoc :password password) (dissoc :password-file))]
      (if interval
        (run-watch! opts interval)
        (run-sync-once! opts)))))

(defn- cmd-change-password [opts]
  (if (:help opts)
    (do (print-usage *out*) 0)
    (let [server-url (util/normalize-server-url (util/required-opt opts :server "--server"))
          iterations (parse-iterations opts crypto/default-kdf-iterations)
          old (old-password opts)
          new (new-password opts)]
      (sync/change-password! server-url old new {:iterations iterations})
      (println "Vault password changed. Update the password on all clients.")
      0)))

(defn- friendly-error [^Throwable t]
  (let [d (ex-data t)
        msg (or (.getMessage t) (str t))]
    (case (:type d)
      :usage (str msg "\nRun `blindmirror help` for usage.")
      :invalid-input msg
      :invalid-envelope "The server returned an invalid vault envelope."
      :invalid-password "Wrong vault password (or the password was changed on the server)."
      :unauthorized "Authentication failed: wrong vault password, or the password was changed on the server."
      :not-initialized msg
      :already-initialized msg
      :vault-mismatch msg
      :manifest-rollback msg
      :manifest-corrupt msg
      :locked msg
      :local-conflict msg
      :unsafe-path msg
      :unsupported-filename msg
      :missing-blob msg
      :corrupt-blob msg
      :sync-conflict msg
      :blob-conflict msg
      :conflict msg
      :server-error msg
      (str "Error: " msg))))

(defn- fail-println [^String s]
  (binding [*out* *err*] (println s) (flush)))

(defn- dispatch [args]
  (let [cmd (first args)
        rest-args (vec (rest args))]
    (cond
      (nil? cmd)
      (do (print-usage *out*) 0)

      (#{"help" "--help" "-h"} cmd)
      (do (print-usage *out*) 0)

      (= cmd "version")
      (do (println (str util/app-name " " util/app-version)) 0)

      (= cmd "server")
      (cmd-server (util/parse-options rest-args server-opts))

      (= cmd "init")
      (cmd-init (util/parse-options rest-args init-opts))

      (= cmd "sync")
      (cmd-sync (util/parse-options rest-args sync-opts))

      (= cmd "change-password")
      (cmd-change-password (util/parse-options rest-args change-password-opts))

      :else
      (do
        (fail-println (str "Unknown command: " cmd))
        (print-usage *err*)
        1))))

(defn run
  "Run the CLI with a vector of arguments and return a process exit code.
  Never calls System/exit, which keeps it testable."
  [args]
  (try
    (dispatch (vec args))
    (catch Throwable t
      (fail-println (friendly-error t))
      (when (System/getenv "BLINDMIRROR_DEBUG")
        (.printStackTrace t))
      1)))

(defn -main [& args]
  (let [code (run args)]
    (flush)
    (when-not (zero? (int code))
      (System/exit (int code)))))
