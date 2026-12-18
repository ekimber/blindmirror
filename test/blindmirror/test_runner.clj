(ns blindmirror.test-runner
  (:require [clojure.test :as test]
            [blindmirror.crypto-test]
            [blindmirror.sync-test])
  (:gen-class))

(defn -main [& _]
  (let [summary (test/run-tests 'blindmirror.crypto-test 'blindmirror.sync-test)
        failures (+ (:fail summary) (:error summary))]
    (shutdown-agents)
    (when (pos? failures)
      (System/exit 1))))
