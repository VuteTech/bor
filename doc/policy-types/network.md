# Network

The **Network** policy type delivers network connections to the nodes
through NetworkManager: Wi-Fi and wired profiles, 802.1X authentication
with a client certificate or a password, WireGuard tunnels, VPNs (OpenVPN,
IKEv2 with strongSwan or Libreswan, OpenConnect, L2TP), MACsec on wired
ports, the CA certificates that validate the other side, certificates the
nodes request for themselves, and a few settings of NetworkManager itself.

Typical uses: putting the corporate WPA3-Enterprise Wi-Fi on every laptop,
signing wired ports in with 802.1X and the machine's certificate, giving
every laptop a WireGuard tunnel with its own key and address, or rolling
out the company VPN with a certificate per machine.

!!! warning "A network change can cut a node off from the server"
    Bind a new policy to a test group first. The agent protects the
    connection a node is using (see [Protection against lockouts](#protection-against-lockouts)),
    but it cannot know that a Wi-Fi the node is not connected to right now
    will work.

## Endpoint prerequisites

| Requirement | Notes |
|---|---|
| NetworkManager 1.20 or newer, running | A node without it reports the policy as **Inapplicable**. Nodes whose network is managed by systemd-networkd or ifupdown alone are not supported. |
| A Wi-Fi backend (`wpa_supplicant` or `iwd`) | For Wi-Fi, for 802.1X on wired ports and for MACsec. Installed by default on desktop distributions. |
| The NetworkManager plugin of the VPN | Only for VPN connections, see the table below. A node without the plugin reports an error that names the package and leaves that profile out. A [Packages](packages.md) policy can install it. WireGuard needs no plugin. |

| VPN | Fedora, RHEL, openSUSE | Debian, Ubuntu |
|---|---|---|
| OpenVPN | `NetworkManager-openvpn` | `network-manager-openvpn` |
| IKEv2 (strongSwan) | `NetworkManager-strongswan` | `network-manager-strongswan` |
| IKEv2 (Libreswan) | `NetworkManager-libreswan` | `network-manager-libreswan` |
| OpenConnect | `NetworkManager-openconnect` | `network-manager-openconnect` |
| L2TP over IPsec | `NetworkManager-l2tp` | `network-manager-l2tp` |

## Server prerequisites

A passphrase, password or key that a policy needs is kept by the
[secrets manager](../user-guide/secrets.md), not in the policy. Typing a
value into a secret field creates a secret when the policy is saved;
**Use a stored secret** chooses an existing one, which several policies
can share. Either way the policy holds only a reference, the value cannot
be shown again, and replacing it under **Settings -> Secrets** updates
the nodes without a new version of the policy.

The secrets manager needs the server's key-encryption key
(`security.master_key_file`, see
[Server configuration](../configuration/server.md#security)), the same one
that protects escrowed disk recovery keys. Without that key the server
refuses to save a policy that contains a secret. Policies in which users
enter their password themselves, or that use client certificates, need no
key.

Back the key file up separately from the database: without it the stored
secrets cannot be decrypted and have to be entered again.

A secret can be limited to node groups. If a policy refers to a secret
that is not available to a node's groups, or the secret cannot be opened,
that node leaves its network settings unchanged and reports the policy as
**Error**; see
[When a value cannot be delivered](../user-guide/secrets.md#when-a-value-cannot-be-delivered).

## The editor

### Connections

Each connection becomes one NetworkManager profile, visible to users in
their network settings under its **Name**. Add a Wi-Fi, wired, WireGuard,
VPN or MACsec connection, or
[import a file](#importing-a-profile-or-vpn-configuration).

#### Wi-Fi

| Field | Notes |
|---|---|
| Network name (SSID) | Up to 32 bytes. |
| The network does not announce its name | For hidden networks. |
| Security | **WPA2/WPA3-Enterprise (802.1X)**, **WPA3-Enterprise 192-bit**, **WPA3-Personal (passphrase)**, **WPA2-Personal (passphrase)**, **Enhanced Open** or **Open**. |
| Passphrase | 8 to 63 characters, for the personal modes. Stored as a secret when the policy is saved and never shown again; **Change** enters a new one or chooses a stored secret. |
| Protected management frames | **Required**, **Optional**, **Off** or NetworkManager's default. |

A passphrase reaches every node the policy is bound to and is stored there
in the profile, readable by root only. Prefer an enterprise mode where the
network supports it.

#### Wired

A wired connection without 802.1X is useful for the settings under
**More settings** (DNS, firewall zone, proxy). Tick **The network port
requires 802.1X authentication** for authenticated ports.

#### 802.1X authentication

Used by the enterprise Wi-Fi modes and by wired connections with 802.1X.

| Field | Notes |
|---|---|
| EAP method | **TLS** (client certificate), **PEAP**, **TTLS** or **PWD** (user name and password). |
| Inner authentication | For PEAP and TTLS: **MSCHAPv2**, **GTC**, and **PAP** with TTLS. |
| Identity | Required. The user or machine name the node signs in with. The placeholders `${hostname}`, `${fqdn}`, `${node_id}` and `${machine_id}` are replaced on the node, so each machine gets its own identity, for example `host/${fqdn}`. |
| Anonymous identity | Optional outer identity, sent unencrypted. |
| Client certificate, Private key | For TLS: the path of a file that already exists on the node, or a `pkcs11:` URI of a certificate and key on a token or TPM. The policy does not distribute certificates or keys; the key never leaves the node. |
| Private key password | **No password needed**, entered by the user, or stored in the policy. |
| Password | For PEAP, TTLS and PWD: **The user enters it once** (kept in the user's keyring), **The user is asked every time**, or **Stored in this policy**. |
| CA certificates of the authentication server | The certificates from the **CA certificates** section the server's certificate must chain to, and optionally the certificate authorities the operating system trusts. |
| Server domain | The server's certificate must be issued for this domain or a subdomain. Required with the system's certificate authorities. |

A policy cannot be released unless the authentication server is validated:
without the check, a node hands its credentials to any access point that
uses the network's name. PWD is the exception, because it does not use
certificates.

A password stored in the policy means every node signs in with the same
account. Use it for a shared machine account only.

!!! note "One identity per profile"
    The identity is part of the profile, and the profile is the same for
    every user of a node. Where each person has to sign in with their own
    account, limit a connection to one user under **Only for these users**,
    or use a client certificate.

With **Client certificate** set to a
[device certificate](#device-certificates), every node signs in with a
certificate it requested for itself, and no files have to exist on the
nodes beforehand.

#### WireGuard

| Field | Notes |
|---|---|
| Private key | **Every node makes its own key** (the default): the key is generated on the node and never leaves it; the server collects the public keys. **One key for all nodes**: the key is stored encrypted in the policy; the gateway cannot tell the nodes apart, and a lost laptop means a new key for all. |
| IPv4 / IPv6 address pool | A network such as `10.90.0.0/24`. The server gives every node one address of it and keeps that address for the node. The first address is left for the gateway. Only with a key per node. |
| Peers | The gateway: its public key, its endpoint (`host:port`), the networks reached through it, an optional preshared key and the keepalive interval. The networks `0.0.0.0/0` and `::/0` send all traffic through the tunnel. |
| The Bor server is reached | **Outside the tunnel** (the default): a tunnel for all traffic leaves the way to the Bor server out, so a broken tunnel cannot cut the node off from its management. **Through the tunnel**: only when the server cannot be reached any other way. |
| Listen port, MTU | Rarely needed. |

On the page of a saved policy, **WireGuard keys of the nodes** lists the
public key and the addresses of every node. **Download the peers for the
gateway** gives them as `[Peer]` sections for the gateway's configuration.
A node appears there once it received the policy.

#### VPN

| Field | Notes |
|---|---|
| Kind | OpenVPN, IKEv2 with strongSwan, IKEv2 with Libreswan, OpenConnect (Cisco AnyConnect and ocserv, GlobalProtect, Pulse, Fortinet, F5, Array) or L2TP over IPsec. |
| Gateway | The host name or address of the VPN gateway. |
| CA certificates of the gateway | Required for OpenVPN. For the others, the operating system's certificate authorities decide when none is selected. |
| The node signs in with | Depends on the kind: a certificate, a user name and password, both, or a pre-shared key. |
| Client certificate | A [device certificate](#device-certificates), or the paths of a certificate and a key that already exist on the node. Libreswan takes the nickname of a certificate in its own database instead. |
| User name, Password | The password is entered by the user and kept in the user's keyring, asked every time, or stored in the policy. A stored password means every node signs in with the same account. |
| Pre-shared key | Stored encrypted. Every node holds the same key, so anyone who has it can pose as the gateway; prefer certificates. |
| Always on | Starts the VPN together with every Wi-Fi and wired connection of the policies, or with the selected ones. The connection fails when the VPN does not come up. A VPN that needs the user to sign in cannot start before somebody is logged in. |
| Encryption and further settings | IKE and ESP proposals and identities for IPsec; port, TCP, data ciphers, digest, lowest TLS version, the name in the gateway's certificate and a tls-crypt or tls-auth key for OpenVPN; further settings of the plugin by name. |

Weak cryptography is refused when the policy is saved: DES, 3DES, MD5,
SHA-1 and Diffie-Hellman groups below 3072 bits in IPsec proposals, and
OpenVPN ciphers other than AES-GCM and CHACHA20-POLY1305. Settings that
make a plugin run a program on the node are refused as well.

To block traffic that would go around an always-on VPN, give the
connection a firewall zone and restrict that zone with a
[Firewalld](firewalld.md) policy.

#### MACsec

MACsec (IEEE 802.1AE) encrypts everything between the node and the switch
port. The switch has to support MKA.

| Field | Notes |
|---|---|
| Runs on | A wired connection of the same policy, or an interface by name. |
| Keys | **Shared key**: the CAK (32 or 64 hexadecimal digits, stored encrypted) and its name, the CKN, the same as on the switch. **802.1X**: the keys come from the authentication server; the 802.1X settings appear below. |
| Encrypt the traffic | Off: the traffic is only protected against changes. |
| Incoming frames | Strict (the default), check only, or off. |

#### Connecting

| Field | Notes |
|---|---|
| Connect automatically | On by default for Wi-Fi, wired, WireGuard and MACsec. A VPN connects by itself only when this is switched on or **Always on** is used. |
| Fallback | Wi-Fi and wired only. The profile is not used while another connection of the policies works. When the node had no managed connection for the given time (10 minutes by default), the agent brings the fallback up. A way back for a node that a broken profile cut off, for example a guest network from which the Bor server can be reached. |
| Priority | -999 to 999. When several networks are in reach, the higher number is used. |
| Report the node as not compliant while it is not connected with this profile | For networks a node must always be on, such as an authenticated wired port. |
| Keep after removal (days) | How long the profile stays on a node after it left the policy, so that an old and a new network overlap during a change. 0: removed at once. |

#### More settings

| Field | Notes |
|---|---|
| Only for these users | Local user names. Empty: every user. |
| MAC address | The hardware address, a generated address that stays the same, or a random one for every connection. |
| Billed by volume | Marks the connection as metered, which software update tools respect. |
| Firewall zone | The firewalld zone of the network. See [Firewalld](firewalld.md). |
| Only on interface | Interface names differ between machines; leave empty unless every node uses the same name. |
| Proxy configuration URL | The address of a PAC file. |
| IPv4, IPv6 | Automatic, off, link-local only or fixed addresses with a gateway; routes; DNS servers and search domains; whether the DNS servers the network announces are ignored; whether the connection may become the default route. Fixed addresses are the same on every node that gets the policy, so they fit a policy for one node. |

### CA certificates

Each entry has a **Name**, by which connections select it, and the
certificate in PEM format. Upload a file or paste the text; **Check
certificate** shows the subject, the key and the expiry date. Several
certificates in one entry are accepted, which lets a CA be replaced
without an interruption: add the new one, wait for the nodes, then remove
the old one.

The server refuses private keys, expired certificates, certificates that
are not CA certificates and RSA keys shorter than 3072 bits.

### NetworkManager settings

| Field | Notes |
|---|---|
| Connectivity check | Turns NetworkManager's periodic check for internet access and sign-in pages on or off, and optionally points it to your own URL. |
| Random MAC address while scanning for Wi-Fi | On or off. |
| Do not create a default "Wired connection" profile | A wired port then works only with a profile from a policy or one a user creates. |
| Devices NetworkManager leaves alone | Interface names with `*` and `?` as wildcards. A pattern that matches the interface a node is connected with is refused on that node. |

**Not managed** leaves a setting as the node has it.

### Profiles Bor did not create

What happens to Wi-Fi and wired profiles that users added themselves:

| Choice | Effect |
|---|---|
| Keep them | The default. |
| Keep them and report the node as not compliant | Only the number of profiles is reported, never their names. |
| Remove them | The profiles are deleted. The one a node is connected with is kept until the node is connected another way. |

VPN, mobile broadband, Bluetooth and virtual interface profiles are never
touched.

!!! warning
    With **Remove them**, a node that leaves the organisation's networks
    cannot join another one unless its user may create a profile again, and
    that profile is removed at the next check. Do not use it on laptops
    that have to reach the Bor server from other networks.

### Device certificates

A device certificate is a certificate every node requests for itself. The
private key is generated on the node and never leaves it. Connections use
the certificate by its name: 802.1X with EAP-TLS, OpenVPN, strongSwan and
L2TP.

| Field | Notes |
|---|---|
| Name | Connections refer to the certificate by this name. |
| Issued by | **The Bor server's certificate authority**, or the organisation's certificate authority over **EST** (RFC 7030) or **SCEP** (RFC 8894). |
| Lifetime (days) | Bor's certificate authority only. 90 days by default, 397 at most. |
| EST service | The address of the service, for example `https://ca.example.org/.well-known/est`, with an optional user name and password. The account stays on the server and is never sent to nodes. |
| SCEP service | The address of the service, its enrolment password, and optionally the SHA-256 fingerprint of the CA certificate, so that nodes refuse an answer from any other authority. |
| CA certificates of the service | The CA certificates the EST or SCEP service's own HTTPS certificate must come from. None: the certificate authorities of the Bor server's operating system. |
| Common name, DNS names | `${hostname}`, `${fqdn}`, `${node_id}` and `${machine_id}` are replaced on the node. Empty common name: the node's full host name. |
| Key | ECDSA P-256 (the default) or P-384, RSA 3072 or 4096. SCEP needs RSA. |

How a certificate is issued:

- With **Bor's certificate authority**, the server signs the node's
  request with the same authority that issues the agent certificates. The
  RADIUS server or VPN gateway has to trust that authority's certificate,
  which the server offers at `https://bor.example.com/agent/ca.crt`.
- With **EST** and **SCEP**, the node sends its request to the Bor server,
  and the server passes it on to the service. Nodes do not need to reach
  the certificate authority, and the server only ever contacts the address
  written in the policy.
- The server checks every request against the policy: a node can only get
  a certificate for the names the policy gives it, with its own host name
  and identifiers filled in.

The node renews the certificate after two thirds of its lifetime and keeps
using the current one until the new one arrived. Every issued certificate
is recorded in the audit log.

Keys are stored as files readable by root only. Keys held in a TPM are
not supported for device certificates; for 802.1X, a `pkcs11:` address of
a certificate and key that already exist on a token or TPM can be entered
as the client certificate and private key.

### Staged rollout

With **Give a new version to a few nodes first**, a released version goes
to a share of the bound nodes (at least one), chosen the same way every
time. The other nodes keep the version they have. After the waiting time:

- when the first nodes reported the profiles in place, the version goes to
  all nodes;
- when more of them than accepted reported an error, or received the
  version and were not heard of again, the rollout stops. A node that lost
  its network looks exactly like that.

Nodes that were offline and never received the version do not count. The
page of the policy shows the state of the rollout. **Give this version to
all nodes** ends the waiting or overrides a stop; otherwise correct the
policy and release it again.

## Importing a profile or VPN configuration

**Import a profile or VPN configuration** turns a file into a connection
of the policy:

- a NetworkManager profile file (`.nmconnection`, from
  `/etc/NetworkManager/system-connections/`) of a Wi-Fi, wired, WireGuard,
  VPN or MACsec connection;
- an OpenVPN client configuration (`.ovpn`), including certificates and
  keys written into the file;
- a WireGuard configuration (`.conf`, as used by `wg-quick`).

Upload the file or paste its text. Before anything is added, the dialog
lists what was changed or left out:

- Values that belong to one machine (the UUID, the interface name, MAC
  addresses, timestamps) are dropped.
- Settings the policy type does not have are listed and ignored.
- Paths of certificates and keys are kept as paths. The files have to
  exist on the nodes; a CA certificate has to be added under **CA
  certificates** and selected.
- A passphrase or password in the file is taken over and encrypted when
  the policy is saved.
- A CA certificate written into an OpenVPN file is added to the policy's
  CA certificates.
- Private keys and addresses of one machine are never taken over: a
  WireGuard private key or a client key inside an OpenVPN file is left
  out. Use a key per node with an address pool, and a device certificate,
  instead.

The file is not stored, and its secrets are not written to the audit log.

## How the agent applies it

The agent creates and changes the profiles through NetworkManager's D-Bus
interface, so they are active at once and need no restart. NetworkManager
stores them, usually in `/etc/NetworkManager/system-connections/`. The CA
certificates, the device certificates and their keys, the WireGuard keys
and the OpenVPN static keys go to `/etc/bor/network/` (keys readable by
root only), the NetworkManager settings to
`/etc/NetworkManager/conf.d/90-bor.conf`.

A profile that is changed or deleted on the node, with `nmcli`, a settings
dialog or an editor, is restored within seconds and recorded as a tamper
event. A device certificate or WireGuard key file that
was changed or deleted cannot be brought back, so the node makes a new key:
it requests a new certificate, or registers the new WireGuard public key,
which the gateway then needs (the address stays the same). A check every ten minutes catches what the file watcher cannot see.

When a policy is unbound, its profiles, certificates, keys and settings
are removed, after the days a connection is kept after removal.

The node page shows what the node last reported under **Network**: the
NetworkManager version and VPN plugins, devices, active connections,
device certificates with their expiry, and WireGuard public keys. Profiles
users created are only counted, never named.

### Several policies

Policies bound to the same node add up. A connection name that appears in
more than one policy goes, as a whole, to the binding with the higher
priority. With equal priorities neither is applied and both policies
report an error. NetworkManager settings are merged setting by setting,
the higher priority winning.

### Protection against lockouts

- **Nothing is removed by default.** Profiles the policy does not mention
  stay.
- **Changes to the connection in use are confirmed.** When a policy
  changes the profile a node is connected with, the agent applies the
  change, reconnects and then has to reach the Bor server. If it cannot,
  NetworkManager puts the previous profile back, the policy reports an
  error, and the same change is not tried again until the policy changes.
- **New tunnels are confirmed too.** A WireGuard or VPN profile that
  connects by itself is created, brought up, and kept only when the Bor
  server still answers. A tunnel that swallows the route to the server is
  removed again and reported as an error.
- **The way to the server stays outside a full tunnel.** See *The Bor
  server is reached* under WireGuard.
- **A fallback profile** brings a node back that lost every managed
  connection, and a **staged rollout** stops a bad version after the
  first nodes.
- **The connection in use is not removed.** A profile that carries the
  node's default route stays until the node is connected another way,
  even when the policy that created it is unbound.
- **The uplink cannot be unmanaged.** A device pattern that matches the
  interface in use is refused.
- **Local override.** An administrator at the machine can stop enforcement
  for a while and fix the network by hand:

    ```bash
    sudo bor-agent network status
    sudo bor-agent network suspend --for 2h
    sudo bor-agent network resume
    ```

    While suspended, the policies report **Non-compliant** with the time
    the suspension ends, and the suspension is recorded on the server.
    Afterwards the policy is enforced again and changes made by hand are
    overwritten.

## Compliance

| Status | Meaning |
|---|---|
| Compliant | Every profile and setting is in place. |
| Non-compliant | A connection marked as required is not connected, other profiles exist and the policy reports them, or enforcement is suspended. |
| Error | NetworkManager refused a profile, a changed or new profile was rolled back, a VPN plugin is missing, a device certificate could not be obtained, or two policies define the same connection with equal priority. |
| Inapplicable | NetworkManager is not running, or every setting is overridden by another policy. |

## Export and import of policies

An exported policy never contains passphrases, passwords or keys. After
importing it on another server, enter them again before releasing the
policy. WireGuard addresses and device certificates belong to the server
that issued them; nodes register and request them again.

## Examples

### eduroam

A Wi-Fi connection with the network name `eduroam`, security
WPA2/WPA3-Enterprise, EAP method PEAP with MSCHAPv2, the password entered
by the user, an anonymous identity such as `anonymous@example.org`, the CA
certificate of your institution's RADIUS server and its server domain.

### Wi-Fi with a certificate per machine

1. Add a device certificate named `machine`, issued by the Bor server's
   certificate authority.
2. Add the Wi-Fi connection with WPA2/WPA3-Enterprise, EAP method TLS,
   the identity `host/${fqdn}` and the client certificate set to the
   device certificate `machine`.
3. Add the CA certificate of the RADIUS server and select it.
4. On the RADIUS server, trust the Bor server's CA certificate for client
   authentication.

### WireGuard for every laptop

1. Add a WireGuard connection with a key per node, an address pool and
   the gateway as the peer. For all traffic, use the networks `0.0.0.0/0`
   and `::/0`.
2. Release the policy and bind it to a test group.
3. Download the peers from the policy's page and add them to the gateway.
   Repeat when new nodes join.
