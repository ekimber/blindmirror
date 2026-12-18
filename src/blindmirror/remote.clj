(ns blindmirror.remote
  "HTTP client for the blindmirror server API."
  (:require [clojure.string :as str]
            [blindmirror.crypto :as crypto]
            [blindmirror.util :as util])
  (:import (java.net URI)
           (java.net.http HttpClient HttpClient$Redirect HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.time Duration)
           (java.util Optional)))

(set! *warn-on-reflection* true)

(def ^:private edn-content-type "application/edn; charset=utf-8")
(def ^:private bin-content-type "application/octet-stream")

(defn make-remote [base-url]
  (let [base (util/normalize-server-url base-url)
        client (-> (HttpClient/newBuilder)
                   (.connectTimeout (Duration/ofSeconds 15))
                   (.followRedirects HttpClient$Redirect/NEVER)
                   (.build))]
    {:client client :base base}))

(defn- header [^java.net.http.HttpResponse resp ^String name]
  (let [^Optional o (.firstValue (.headers resp) name)]
    (when (.isPresent o) (.get o))))

(defn- error-info [^java.net.http.HttpResponse resp]
  (let [body (try (util/read-edn (String. ^bytes (.body resp) "UTF-8")) (catch Exception _ nil))]
    (if (map? body) body {:error "unknown-error"})))

(defn- unexpected! [resp context]
  (let [info (error-info resp)
        status (.statusCode ^java.net.http.HttpResponse resp)
        err (:error info)]
    (cond
      (= status 401)
      (throw (util/ex :unauthorized
                      "Authentication failed: wrong vault password, or the password was changed on the server."
                      {:status status :error err}))

      (= status 409)
      (throw (util/ex :conflict (str context " conflicted with another update.") {:status status :info info}))

      :else
      (throw (util/ex :server-error
                      (str context " failed (HTTP " status (when err (str ": " err)) ").")
                      {:status status :error err :info info})))))

(defn- send!
  ^java.net.http.HttpResponse
  [{:keys [^HttpClient client ^String base]} method path
   {:keys [auth body content-type if-match if-none-match accept]}]
  (let [headers (cond-> {"Accept" (or accept "application/edn")}
                  auth (assoc "X-Vault-Auth" (crypto/b64-encode ^bytes auth))
                  if-match (assoc "If-Match" (str if-match))
                  if-none-match (assoc "If-None-Match" (str if-none-match)))
        builder (-> (HttpRequest/newBuilder)
                    (.uri (URI/create (str base path)))
                    (.timeout (Duration/ofMinutes 10)))
        _ (doseq [[k v] headers] (.header builder ^String k ^String v))
        builder (if body
                  (do (.header builder "Content-Type" ^String (or content-type bin-content-type))
                      (.method builder ^String method (HttpRequest$BodyPublishers/ofByteArray ^bytes body)))
                  (.method builder ^String method (HttpRequest$BodyPublishers/noBody)))
        req (.build builder)]
    (.send client req (HttpResponse$BodyHandlers/ofByteArray))))

(defn info
  "Fetch public server information."
  [remote]
  (let [^java.net.http.HttpResponse resp (send! remote "GET" "/api/v1/info" {})]
    (if (= 200 (.statusCode ^java.net.http.HttpResponse resp))
      (util/read-edn (String. ^bytes (.body resp) "UTF-8"))
      (unexpected! resp "Server info request"))))

(defn get-envelope
  "Fetch the public key envelope, or nil when the vault has not been initialised."
  [remote]
  (let [^java.net.http.HttpResponse resp (send! remote "GET" "/api/v1/envelope" {})]
    (case (.statusCode ^java.net.http.HttpResponse resp)
      200 (util/read-edn (String. ^bytes (.body resp) "UTF-8"))
      404 nil
      (unexpected! resp "Fetching vault envelope"))))

(defn put-envelope
  "Create or replace the key envelope.  `auth` may be nil only when creating
  the vault for the first time."
  [remote envelope auth]
  (let [body (crypto/utf8 (pr-str envelope))
        ^java.net.http.HttpResponse resp (send! remote "PUT" "/api/v1/envelope"
                                                {:auth auth :body body :content-type edn-content-type})]
    (case (.statusCode ^java.net.http.HttpResponse resp)
      200 true
      201 true
      (unexpected! resp "Storing vault envelope"))))

(defn- response-version [resp]
  (try
    (Long/parseLong (or (header resp "X-Vault-Version") "0"))
    (catch Exception _
      (throw (util/ex :server-error "Server returned an invalid manifest version.")))))

(defn get-manifest
  "Fetch the encrypted manifest.  Returns {:version long :bytes byte[]}.

  With :known-version, sends If-None-Match and returns
  {:version long :not-modified true} when the server still has that version.
  With :wait-seconds (1..30), holds the request open until the version changes
  or the wait times out."
  ([remote auth]
   (get-manifest remote auth {}))
  ([remote auth {:keys [known-version wait-seconds]}]
   (let [path (if (and wait-seconds (pos? (long wait-seconds)))
                (str "/api/v1/manifest?wait=" (long wait-seconds))
                "/api/v1/manifest")
         opts (cond-> {:auth auth :accept bin-content-type}
                (some? known-version) (assoc :if-none-match (str "\"" (long known-version) "\"")))
         ^java.net.http.HttpResponse resp (send! remote "GET" path opts)
         status (.statusCode resp)]
     (cond
       (= 200 status)
       {:version (response-version resp) :bytes (.body resp)}

       (= 304 status)
       {:version (response-version resp) :not-modified true}

       :else
       (unexpected! resp "Fetching manifest")))))

(defn put-manifest
  "Conditionally replace the manifest.  Returns {:ok true :version new} on
  success or {:conflict true :version current} on a version mismatch."
  [remote auth base-version ^bytes ciphertext]
  (let [^java.net.http.HttpResponse resp (send! remote "PUT" "/api/v1/manifest"
                                                {:auth auth :body ciphertext :if-match base-version
                                                 :content-type bin-content-type :accept "application/edn"})
        status (.statusCode resp)]
    (cond
      (= 200 status)
      (let [edn (try (util/read-edn (String. ^bytes (.body resp) "UTF-8")) (catch Exception _ {}))]
        {:ok true :version (or (:version edn) (inc base-version))})

      (= 409 status)
      (let [info (error-info resp)]
        {:conflict true :version (or (:version info) 0)})

      (= 412 status)
      {:conflict true :version 0}

      :else
      (unexpected! resp "Committing manifest"))))

(defn put-blob
  "Upload an encrypted blob under `id`.  Returns :ok or :conflict."
  [remote auth id ^bytes ciphertext]
  (when-not (util/validate-id id)
    (throw (util/ex "Invalid blob id." {:type :invalid-input :id id})))
  (let [^java.net.http.HttpResponse resp (send! remote "PUT" (str "/api/v1/blobs/" id)
                                                {:auth auth :body ciphertext :content-type bin-content-type :accept "application/edn"})
        status (.statusCode resp)]
    (cond
      (<= 200 status 299) :ok
      (= 409 status) :conflict
      :else (unexpected! resp "Uploading blob"))))

(defn get-blob
  "Download an encrypted blob, or nil if it does not exist."
  [remote auth id]
  (when-not (util/validate-id id)
    (throw (util/ex "Invalid blob id." {:type :invalid-input :id id})))
  (let [^java.net.http.HttpResponse resp (send! remote "GET" (str "/api/v1/blobs/" id) {:auth auth :accept bin-content-type})
        status (.statusCode resp)]
    (case status
      200 (.body resp)
      404 nil
      (unexpected! resp "Downloading blob"))))
