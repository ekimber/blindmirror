(ns vaultsync.test-runner
  (:require [clojure.test :as test]
            [vaultsync.crypto-test]
            [vaultsync.sync-test])
  (:gen-class))

(defn -main [& _]
  (let [summary (test/run-tests 'vaultsync.crypto-test 'vaultsync.sync-test)
        failures (+ (:fail summary) (:error summary))]
    (shutdown-agents)
    (when (pos? failures)
      (System/exit 1))))
