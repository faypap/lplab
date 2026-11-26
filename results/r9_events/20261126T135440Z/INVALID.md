# INVALID RUN (R9, unfiltered security_socket_sendmsg)

Every trial failed in `kubectl exec` ("error executing command in container"): no trigger ran.
The harness labelled the trials BLOCKED because the failed exec produced no packets and its
error text contained "not permitted". The verdicts in results/r9_udp.csv for this run_id are
therefore wrong and must not be used; commit ce061a2's message is wrong for the same reason.
See docs/r9_hypotheses_addendum.yaml. Kept as evidence that a deny-all policy on
security_socket_sendmsg breaks exec into the pod.
