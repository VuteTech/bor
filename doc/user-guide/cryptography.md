# Quantum readiness

Bor keeps an inventory of the cryptography in use on the managed nodes,
classified against the NSA Commercial National Security Algorithm Suite
2.0 (<abbr title="Commercial National Security Algorithm Suite">CNSA</abbr> 2.0).
It answers three questions: which algorithms a node relies on, which of
them a quantum computer would break, and where they are configured.

- **Each node** has a **Cryptography** section in its details
  (**Fleet -> Nodes**, select a node): every asset the agent reported,
  with its status and the file or command it was read from. This is part
  of every edition.
- **The fleet** has the **Quantum Readiness** page
  (**Fleet -> Quantum Readiness**) in Bor Enterprise: the findings across
  all nodes, filters, what the server itself negotiates, exports, a
  signed readiness report and a remediation plan.

Both require `node:view`; a user whose role is limited to node groups
sees the nodes of those groups.

## What the agent collects

The agent reads the node's cryptographic configuration when it connects,
once an hour after that, and right after it applies a
[System crypto policy](../policy-types/crypto-policy.md). It sends the
inventory only when something changed.

| Area | What is reported |
|---|---|
| System crypto policy | The active crypto-policies profile (Fedora, RHEL, openSUSE) |
| TLS | The key exchange groups and minimum protocol version OpenSSL is configured with; the installed TLS libraries (OpenSSL, GnuTLS, NSS) and whether OpenSSL offers ML-KEM; the certificate authorities in the system CA bundle, as counts per key algorithm (informational: the authorities choose their algorithms) |
| SSH | The SSH server's host key types, the key exchange algorithms it offers and whether it listens on the network; the types of the users' authorized keys and key pairs, as counts |
| Package signing | The algorithm and size of each key the package manager trusts (rpm keyring, apt keyrings, apk keys, the keys of system Flatpak remotes) |
| Disk encryption | The cipher and key size of the encrypted volumes; system file systems that are not encrypted; volumes that unlock through a Tang server |
| VPN | The algorithms of the configured WireGuard, IPsec (Libreswan, strongSwan) and NetworkManager VPN connections |
| Wi-Fi | The security mode of the saved networks |
| Secure Boot | The signature algorithms of the certificates in the firmware key databases |
| Kerberos | The encryption types allowed in `krb5.conf` and present in keytabs |
| Browsers | Installed Firefox and Chromium-based browsers with their versions; for Firefox, whether an enterprise policy turns the post-quantum key agreement off or the CNSA 2.0 one (ML-KEM-1024) on |
| Bor agent | The key exchange and certificate of the agent's own connection to the server |

The inventory describes algorithms, never secrets. No key material,
passwords or pre-shared keys are read. SSH user keys are reported as
counts per type, without user names. Personal Wi-Fi networks are counted
by security mode, without their names.

## How findings are classified

| Status | Meaning |
|---|---|
| **Post-quantum** | A CNSA 2.0 algorithm, or a hybrid that includes one: ML-KEM key exchange, ML-DSA or SLH-DSA signatures, and symmetric ciphers with 256-bit keys. |
| **CNSA 1.0** | Approved by the previous suite and still accepted during the transition, for example ECDH and ECDSA with P-384 or RSA with 3072 bits or more. A quantum computer would break it. |
| **Quantum-vulnerable** | Classical public-key cryptography outside CNSA 1.0, for example X25519, Ed25519, P-256 or RSA-2048, and symmetric ciphers with 128-bit keys. Secure today, not against a quantum computer. |
| **Legacy** | Weak already today: SHA-1 signatures and key exchange, DSA, RC4, DES and 3DES, RSA and Diffie-Hellman below 2048 bits, WEP and open Wi-Fi networks. |
| **Informational** | Reported for context and not classified, such as a library version. |
| **Unrecognised** | An algorithm name Bor does not know. |

A node's overall status is the worst status among its findings.

Most nodes show quantum-vulnerable findings even when post-quantum key
exchange is on: servers and clients keep classical algorithms as a
fallback for peers that do not support the new ones. Treat the inventory as a
list of where classical cryptography can still be negotiated, and remove
the fallbacks in the order your environment allows.

## The Quantum Readiness page

!!! info "Bor Enterprise only"
    The Quantum Readiness page is a Bor Enterprise feature, available
    while the license includes the `reports` feature. The community
    server collects and classifies the same inventory and shows it per
    node; moving to Bor Enterprise of the same version makes the page
    appear with the data already collected.

The cards at the top count the nodes by their overall status, including
the nodes that have not reported an inventory.

The toolbar limits what the cards and both lists describe:

- **Search** and the status buttons narrow the rows shown.
- **Node group** keeps the nodes of one node group.
- **Reachable from the network** keeps only the assets of services that
  listen on a network address, such as an SSH server that is not bound
  to the loopback address. These are the ones an outside party can
  record traffic of today.
- **Roots of trust** keeps only the keys other trust derives from:
  package signing keys and the Secure Boot key databases.

**Findings**
:   One row per distinct algorithm in use: the area, the component, the
    use (key exchange, signature, encryption), the algorithm, its status
    and the number of nodes. Select the node count to see those nodes.
    Where a policy type deals with a finding, the row links to a new
    policy of that type (see [From a finding to a policy](#from-a-finding-to-a-policy)).
    The links need `policy:create`.

**Nodes**
:   One row per node with its counts per status. Select a node to open
    it in the node list; its details have a **Cryptography** section that
    lists every asset with its source, such as the file or command it was
    read from.

**Server**
:   Under **Web interface**: what browsers, API clients and enrolling agents negotiated with the
    server's web interface port since the server started: the TLS version,
    the key exchange group, its status and the number of connections.
    Client addresses are not recorded. When every row is post-quantum,
    [strict cryptography](../configuration/tls.md#post-quantum-key-exchange)
    can be turned on without locking clients out. The counts start again
    at zero when the server restarts; the
    `bor_web_tls_handshakes_total` metric keeps the history in your
    monitoring system.

    Under **Connections to other services**: what the server negotiated
    the last time it connected to each service it is configured to use,
    such as the LDAP directory, the syslog collector, Tang servers,
    Flatpak repositories, the identity
    providers, the mail relay, report webhooks, the time stamp authority
    and the CA renewal service. Each row has the TLS version, the key
    exchange group with its status and the key of the certificate the
    service presented. A service that is not post-quantum has to be
    upgraded or reconfigured on its own side. When every row is
    post-quantum,
    [strict outbound cryptography](../configuration/tls.md#connections-to-other-services)
    can be turned on. The list starts empty when
    the server restarts and fills as the server connects. Users whose
    access is limited to some node groups do not see it.

Nodes that run an agent older than this feature, or that have not
reported yet, are listed without an inventory.

## Acting on the findings

| Finding | What to do |
|---|---|
| TLS or SSH without ML-KEM key exchange | Bind a [System crypto policy](../policy-types/crypto-policy.md) with the post-quantum subpolicy where the release needs one, or update to a release that has it by default. For the SSH server alone, or on distributions without crypto-policies, use an [SSH server](../policy-types/ssh-server.md) policy. |
| Legacy algorithms in TLS or SSH | Move the nodes from the `LEGACY` profile to `DEFAULT` or `FUTURE` with a System crypto policy. |
| Old browsers | Update them, for example with a [Software updates](../policy-types/updates.md) policy. Current Firefox and Chromium releases negotiate ML-KEM. |
| Package signing keys, Secure Boot certificates | These depend on the distribution and the hardware vendor. Record them in the remediation plan with the vendor's date. |
| Wi-Fi and VPN | Change the network or gateway configuration; the node only reflects it. |

### From a finding to a policy

On the **Findings** list of the Quantum Readiness page (Bor Enterprise),
a row links to the policy type that deals with
it. What a policy can do differs, and the link says which case it is.

| Finding | Link | What the policy does |
|---|---|---|
| System crypto policy that is not post-quantum | **Set with a policy** -> [System crypto policy](../policy-types/crypto-policy.md) | Sets the profile on the nodes |
| SSH server key exchange or host key | **Set with a policy** -> [SSH server](../policy-types/ssh-server.md) | Sets the algorithms and replaces weak host keys |
| Firefox with the post-quantum key agreement turned off by policy | **Set with a policy** -> [Firefox](../policy-types/firefox.md) | **Post-Quantum Key Agreement Enabled** locks the hybrid on; **CNSA 2.0 Key Agreement Enabled** adds ML-KEM-1024 (Firefox 154 and later, not ESR) |
| Browser too old to offer the hybrid (Firefox before 132, Chromium-based before 131) | **Update with a policy** -> [Software updates](../policy-types/updates.md) | Keeps the packages up to date. Chrome, Chromium and Edge have no policy for the key agreement: current versions always offer the hybrid |
| Volume that unlocks through a Tang server | **Set with a policy** -> [Disk encryption](../policy-types/disk-encryption.md) | Chooses how volumes unlock, for example a TPM together with Tang. The Tang exchange uses a P-521 key, which is CNSA 1.0 |
| Volume with a cipher below AES-256, or a system file system that is not encrypted | **Require with a policy** -> [Disk encryption](../policy-types/disk-encryption.md) | States the requirement (encryption, minimum key size), so the node is reported as not compliant. Bor does not encrypt or re-encrypt a disk; that is done by hand or at installation |

Findings without a link, such as VPN, Wi-Fi, Kerberos, Secure Boot and
package signing keys, have no policy type yet or depend on a third party
(the firmware vendor, the distribution, the network).

## Exports, readiness report and remediation plan

These are on the Quantum Readiness page.

**Export**
:   Downloads the inventory as CSV (one row per finding on each node),
    JSON, CycloneDX (a cryptographic bill of materials), or the
    remediation plan as a plan of action and milestones.

**Readiness report**
:   Generates a [compliance report](reports.md) of the inventory against
    CNSA 2.0, signed and kept as evidence like every other report.
    Post-quantum and CNSA 1.0 findings count as compliant,
    quantum-vulnerable and legacy ones as non-compliant. It requires
    `report:create`.

**Plan**
:   Each finding can carry a remediation plan entry: what will be done,
    by whom and by when. Entries appear in the **Plan** column and in the
    plan of action export. Editing them requires `report:manage`, and
    every change is written to the audit log.
