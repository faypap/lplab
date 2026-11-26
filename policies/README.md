# Policies

`obs-*` are observation policies (action Post) and apply to every pod. All `enf-*` policies are
enforcement policies scoped to the test pod with `podSelector: {matchLabels: {run: egress-test}}`.

**Never apply an `enf-*` policy without its `podSelector`.** Without it, a deny-all on
`security_socket_connect` or `security_socket_sendmsg` applies to every process on the node,
including the kubelet and the container runtime.

| policy | hook · action | used in |
|---|---|---|
| obs-egress-syscall-connect | sys_connect · Post | R1, R3 (narrow) |
| obs-egress-tcp-connect | tcp_connect · Post | R1, R3 (wide); witness in R2, R4, R5, R7, R8 |
| enf-egress-syscall-connect | sys_connect · Sigkill | R2, R8 |
| enf-egress-syscall-connect-override | sys_connect · Override + Sigkill | R2, R5, R8 |
| enf-egress-tcp-connect-sigkill | tcp_connect · Sigkill | R4, R5, R8 |
| enf-egress-tcp-connect-override | tcp_connect · Override (rejected at load) | R4 |
| enf-egress-secsock-override | security_socket_connect · Override (deny-all) | R4, R5, R8 |
| enf-egress-allowlist-secsock.yaml.tmpl | security_socket_connect · Override (allow-list, rendered per run) | R7, R8 |
| enf-egress-syscall-send-override | sys_sendto / sys_sendmsg / sys_sendmmsg · Override | R9 |
| enf-egress-secsock-sendmsg-override | security_socket_sendmsg · Override, unfiltered: **breaks `kubectl exec`**, kept only as evidence of the invalid run | R9 (invalid) |
| enf-egress-secsock-sendmsg-inet-override | security_socket_sendmsg · Override, AF_INET / AF_INET6 / AF_PACKET only | R9 |
