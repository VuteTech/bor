# Running several servers

Two or more Bor servers can work on one PostgreSQL database behind a load
balancer. All of them are active: each serves the web interface and keeps
the policy streams of the agents that reach it. When one stops, its agents
connect to another within seconds to a minute, and no policy change is
missed.

!!! info "Bor Enterprise only"
    Several servers on one database are a Bor Enterprise feature, switched
    on by a license with `bor.high-availability`. A community server has to
    run alone: it ignores the settings described here and does not see
    other servers on its database.

It does not matter which server a browser or an agent reaches. A server
passes a request on when the node it is about is connected to another one:
actions on a node, the remote shell and desktop assistance.

## What the servers share

| Shared | How | If it differs |
|--------|-----|---------------|
| PostgreSQL database | the same [database](../configuration/server.md#database) settings | they are separate installations |
| Internal CA | the same files in `/var/lib/bor/pki/ca`, or the same `ca.*` settings | the server that starts later stops with an error |
| JWT secret | the same `security.jwt_secret` | the server that starts later stops with an error |
| Key-encryption key | the same key and key id | the server that starts later stops with an error, also when a different key has the same id |
| Other settings | the same `server.yaml` | depends on the setting |

PostgreSQL is still a single point of failure. Make it highly available
with the means of your platform. While it cannot be reached, agents keep
enforcing the policies they have.

The server certificate in `/var/lib/bor/pki/ui` belongs to each server and
is created at the first start.

## Set up

1. Install and start the first server as usual, or use the one you have.
2. On it, set the shared name agents and browsers use, a fixed JWT secret,
   and switch the cluster on:

    ```yaml title="/etc/bor/server.yaml"
    server:
      hostnames: ["bor.example.com"]
    security:
      jwt_secret: "the same 32 or more random characters on every server"
    cluster:
      enabled: true
    ```

    `hostnames` lists the names clients connect to, so the file can be the
    same on every server. Each server adds its own host name to its
    certificate by itself. Add another name only when a browser has to reach
    one particular server under a name that is not its host name.

    Restart it.

3. On the second server, install the package but do not start it. Copy
   from the first one, with the same owner and permissions:
    - `/etc/bor/server.yaml`, and `/etc/bor/server.env` if you use it;
    - the directory `/var/lib/bor/pki/ca`;
    - the key-encryption key file.

4. Start the second server. Its log says `cluster: running as server "bor2"
   next to other servers on this database`, and **Settings -> Servers** lists
   both with the number of nodes connected to each.

!!! danger "Switch the cluster on for every server"
    A server without `cluster.enabled` expects to be alone. It does not
    see the others: agents miss changes made through it, and at its start
    it closes the remote sessions of the others.

### Between the servers

Open TCP port `8446` between the servers, and to nobody else. They pass
requests on over it, with TLS 1.3 and certificates they create at every
start and exchange, sealed, through the database. There is nothing to
issue or renew, and no other client is let in.

| Setting | Default | When to change it |
|---------|---------|-------------------|
| `cluster.listen` | `:8446` | The port is taken, or only one network interface should be used. |
| `cluster.advertise_address` | the address of the interface with the default route | The host has several networks, or the others reach it under another address. A host name, an IP address, or either with a port. |

What the servers tell each other carries the time it was written and is
acted on once, within two minutes. Keep the clocks of the servers
together (NTP or chrony): a server whose clock is off by more ignores the
others, and its log says `ignoring a notification that is not from now`.

The log says `cluster: other servers reach this one at ...`. **Settings ->
Servers** shows whether the server you use reaches the others. When it does
not, policies still arrive everywhere; only actions and remote sessions on
the nodes of the other server fail.

Each server opens up to 25 database connections, one more for
notifications and one for health checks. Check `max_connections` of
PostgreSQL. The servers need a direct connection: a pooler in transaction mode, such as PgBouncer, carries
neither the notifications nor the locks they use.

## The load balancer

Balance TCP connections and leave TLS to Bor. Agents identify themselves
with client certificates, which a balancer that ends TLS would remove.

| Port | Traffic | Notes |
|------|---------|-------|
| web port (`8443` or `443`) | browsers, enrollment | Sending a browser to the same server each time (source address affinity) saves a detour, but is not needed. |
| `8444` | agents | Long-lived connections. Agents send a keepalive every minute; set the idle timeout to three minutes or more. |

Check `GET /readyz` on the metrics port of each server, for both ports: it
answers `503` when the server cannot use the database or is stopping. The
metrics port is open only on the server itself by default, so set
`metrics.listen_addr` to an address the balancer reaches, and let nobody else
through the firewall. See [Health checks](monitoring.md#health-checks). With
HAProxy:

```text title="haproxy.cfg"
defaults
    mode tcp
    timeout connect 5s
    timeout client 3m
    timeout server 3m
    timeout check 5s

frontend bor_web
    bind :8443
    default_backend bor_web_servers

frontend bor_agents
    bind :8444
    default_backend bor_agent_servers

backend bor_web_servers
    option httpchk
    http-check send meth GET uri /readyz
    default-server check port 9090 inter 5s fall 3 rise 2
    server bor1 bor1.example.com:8443 send-proxy-v2
    server bor2 bor2.example.com:8443 send-proxy-v2

backend bor_agent_servers
    option httpchk
    http-check send meth GET uri /readyz
    default-server check port 9090 inter 5s fall 3 rise 2
    server bor1 bor1.example.com:8444 send-proxy-v2
    server bor2 bor2.example.com:8444 send-proxy-v2
```

A server that becomes not ready gets no new connections; those that are
open stay. When the database is away for all servers, none is ready and
the shared name does not answer until it is back.

`send-proxy-v2` tells the servers the address of the client, for the audit log
and the rate limits. Every server has to expect it from the address of the
balancer:

```yaml title="/etc/bor/server.yaml"
server:
  proxy_protocol_from: ["192.0.2.20"]
```

Set it on both sides or on neither; with one alone, connections fail. See
[Client addresses behind a load balancer](../configuration/server.md#client-addresses-behind-a-load-balancer).
A balancer that keeps the source address of the clients does not need it.

Agents use the shared name as `server.address`. It has to be in
`server.hostnames` of every server, because agents check the certificate
against it.

## When a server stops

- **Stopped or restarted:** it signs off, and its nodes show as offline
  until they have connected to another server.
- **Crashed or cut off:** the others remove it after 20 seconds and mark
  its nodes offline.

A remote shell or desktop session ends with the server that relays it, the
one the node was connected to when the session was opened. Until a crashed
server is removed, actions on its nodes fail with "the server this node is
connected to cannot be reached".

Agents reconnect after one second, then at growing intervals of up to a
minute.

Upgrade one server after the other. The first one that starts with a new
version changes the database, so do not leave servers of different versions
running longer than the upgrade takes, and read the release notes first.
A server of a version that does not write the time into what it tells the
others is not heard by one that expects it: until all servers run the same
version, a change made on one may reach the nodes of another only when they
reconnect.

## Without a valid license

The license decides only whether a server may **start next to others**. It
never stops a server that runs, and never separates servers. Agents keep
enforcing their policies in any case.

| License | Servers that run | A server that starts |
|---------|------------------|----------------------|
| valid | keep running | joins |
| ended | keep running | joins. Administrators see that the license has ended. |
| removed, unreadable or not mounted | keep running | joins for 30 days after a server last saw the license; administrators see until when |
| never there, or gone for longer than 30 days | keep running | runs when it is alone. Otherwise it waits. |

A server that waits accepts no connections, says so in its log
(`cluster: waiting: no license for running several servers`) and looks
every 5 seconds whether it is alone. When the running server stops, it takes
over at once; when that one crashed, after about 20 seconds. It also joins
within about a minute once a license is installed. So a
system that has lost its license for good falls back from several active
servers to one active and the others in reserve.

The same wait of 20 seconds applies to a server without a license that
crashed and starts again: it waits until its earlier self is forgotten.

## CA rotation

Run the steps of a rotation on one server, then copy
`/var/lib/bor/pki/ca` to the others, or keep it on storage all servers
mount. Servers read the trusted certificates again every minute. After the
new CA is activated, restart every server, one after the other.

## Kubernetes

Each replica of a Deployment is one server. The pod name is its name, so
nothing has to be set per pod.

- **CA:** create it before the first start, put it into a Secret and mount
  it in every pod (`BOR_CA_CERT_FILE`, `BOR_CA_KEY_FILE`). Pods that create
  a CA each are refused by the first one. With `ca.post_quantum`, the
  directory of the certificate file also needs `pq/ca.crt` and `pq/ca.key`,
  because the server cannot create them in a Secret.
- **JWT secret, key-encryption key, license:** the same Secrets in every
  pod. A pod whose license Secret is missing still joins for 30 days.
- **Data directory:** `/var/lib/bor` can be an `emptyDir`. It holds the
  certificate of the web interface, which each pod creates for itself. Set
  `server.hostnames` to the names clients use, not to pod names.
- **Update strategy:** `RollingUpdate` with `maxSurge: 1` and
  `maxUnavailable: 0`. New pods join next to the old ones, and a pod signs
  off when it is told to stop. It needs up to 15 seconds, within the
  default termination period of 30.
- **Services:** balance TCP. No session affinity is needed.
- **Client addresses:** a Service with `externalTrafficPolicy: Cluster` can
  hide them. Use `Local`, or the PROXY protocol when the load balancer
  in front supports it (`BOR_PROXY_PROTOCOL_FROM`).
- **Between the pods:** allow TCP port `8446` from pod to pod when a
  NetworkPolicy restricts them. It belongs into no Service. A pod finds its
  own address; to set it, use `status.podIP` for
  `BOR_CLUSTER_ADVERTISE_ADDRESS`.
- **Probes:** use `/readyz` for readiness and `/healthz` for startup and
  liveness, both on the metrics port, as the Helm chart does. Set
  `BOR_METRICS_ADDR` to `:9090`, because probes do not reach the loopback
  address. The readiness probe keeps clients away from a pod that waits for a
  license. Such a pod never becomes ready while another one runs, so
  a rolling update stops there and the old pods keep serving.
- **Changing the JWT secret or the key-encryption key** does not work as a
  rolling update: new pods are refused while old ones run, and the old ones
  keep serving. Scale to 0, change it, scale up.

## What is limited

- **Rate limits** for sign-in, enrollment and remote sessions count on each server, so the
  effective limit grows with the number of servers.
- **Without the PROXY protocol**, or a balancer that keeps the source
  address, all clients share the 10 sign-in requests a minute of each server,
  and the audit log shows the address of the balancer.
- **Metrics** about nodes and policies come from the database and are the
  same on every server. Do not add them up.
- **Automatic renewal of the CA certificate** (`ca_renewal`) needs the same
  configuration on every server. One asks the authority and all install the
  certificate, but each has to be restarted to use it.
- **ACME** certificates (`acme.*`) are ordered by each server, and the check
  of the authority may reach another one. Use a certificate from elsewhere
  (`tls.cert_file`).
