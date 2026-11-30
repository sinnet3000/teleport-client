# teleport-client

An experimental, reverse-engineered Go client for UniFi Teleport. It implements
the Teleport cloud exchange, authenticated STUN nomination, in-process
WireGuard, and a local SOCKS5 proxy.

This project is intended for interoperability research, experimentation, and
authorized use with systems you own or administer. It is unofficial,
unsupported, and may stop working if the underlying service or protocol
changes.

Users are responsible for ensuring that their use complies with applicable
laws, software licenses, service terms, and Ubiquiti terms.

It is primarily intended for headless systems and selective access through a
local SOCKS5 proxy without routing the entire host through the tunnel.

> **Notice of non-affiliation:** This project is not affiliated with, endorsed
> by, or officially connected to Ubiquiti Inc. UniFi and Teleport are
> trademarks of their respective owners.

## Repository layout

- `main.go`: CLI lifecycle and in-tunnel UDP echo loop.
- `api.go` and `session.go`: Teleport API exchange and local session state.
- `stun.go` and `nomination.go`: STUN mechanics and Teleport endpoint selection.
- `wireguard.go` and `socks5.go`: tunnel transport and local proxy integration.
- `peermtu.go` and `udpecho.go`: route MTU discovery and RFC 8899 datagram PLPMTUD probing.
- `internal/tunnet`: vendored netstack wrapper with tailored TCP buffer scaling and cubic congestion control.
- `*_test.go`: unit tests for protocol and transport components.
- `wireguard_integration_test.go`: offline integration tests against a real wireguard-go device and `wg` CLI (build tag `integration`).

## Requirements

- Go 1.26.11 or later (see `go.mod`)
- A reachable UniFi console with Teleport enabled
- A fresh `https://teleport.ui.link/<UUID>` invite for the first pairing

## Get a binary

Download a release binary, or build your own.

**Release**: grab `teleport-client_<os>_<arch>` (or `.exe` on Windows) for
your platform from the [GitHub Releases](https://github.com/sinnet3000/teleport-client/releases)
page, then `chmod +x` it (not needed on Windows).

**Build from source**:

```sh
git clone https://github.com/sinnet3000/teleport-client.git
cd teleport-client
make build   # cross-compiles all platforms into bin/
```

That fills `bin/` with a `teleport-client_<os>_<arch>` for each platform
listed in `PLATFORMS` in the `Makefile`. A few other targets:

```sh
make test    # go test ./...
make vet     # go vet ./...
make clean   # remove bin/
```

The commands below assume the binary is installed or renamed to
`teleport-client` and available on your `PATH`. You can also invoke a downloaded
or locally built binary by its path; the flags are the same.

## First connection

Use the UUID portion of a fresh invite. Store the resulting session JSON in a
private location; it contains credentials and must not be committed or shared.

```sh
teleport-client \
  --session-file ~/.config/teleport-client/session.json \
  --invite <uuid-or-url>
```

Leave that process running. You should see all of this in the output:

- `level=INFO msg="endpoint selected" ... mode=per_tuple_nomination`
- `level=INFO msg="WireGuard tunnel ready" ...`
- periodic `level=INFO msg="UDP echo statistics" ...` summaries
- `level=INFO msg="SOCKS5 proxy listening" address=127.0.0.1:1080 ...`

Stop it with Ctrl-C. The saved session remains available for reconnecting.

## Reconnect

Do not reuse the invite UUID. Reuse the saved session instead:

```sh
teleport-client \
  --session-file ~/.config/teleport-client/session.json
```

If a prior session no longer receives a console candidate, create a new invite
and run the first-connection command again with a new session-file path.

During startup, the client retries compatible observed and console-advertised
endpoints if the first WireGuard handshake does not complete. If an established
tunnel later stops answering its in-tunnel health probe for about one minute,
the client compares the probe failure with WireGuard handshake and receive
progress. It keeps a demonstrably active tunnel up if only the echo service is
unavailable; otherwise it tries the current endpoint first, then the next known candidate
while the 30-second scan budget allows. It starts no new switch after the
deadline. If the scan finds no WireGuard progress, it closes the old tunnel
and performs a fresh ICE/CONNECT negotiation with the saved session so
the console can advertise a new UDP tuple. The SOCKS listener is recreated as
part of that recovery; existing connections cannot survive a broken tunnel.

## Use the SOCKS proxy

The proxy defaults to loopback and supports TCP CONNECT. `socks5h` resolves
hostnames inside the Teleport tunnel.

```sh
curl --proxy socks5h://127.0.0.1:1080 https://ipinfo.io/json
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

The proxy defaults to loopback with no authentication. Binding it to a
non-loopback address without credentials exposes it to other hosts on that
network. To require username/password auth (SOCKS5 method 0x02), pass both
flags:

```sh
teleport-client --invite <uuid> --socks5 0.0.0.0:1080 \
  --socks5-user alice --socks5-pass 'secret'
curl --proxy socks5h://alice:secret@127.0.0.1:1080 https://ipinfo.io/json
```

`--socks5-pass` is visible in the process list and shell history. Prefer the
`TELEPORT_SOCKS5_PASS` environment variable instead of the flag (it is only
read when `--socks5-user` is set):

```sh
export TELEPORT_SOCKS5_PASS='secret'
teleport-client --invite <uuid> --socks5 0.0.0.0:1080 --socks5-user alice
```

When credentials are set, only username/password is accepted (NoAuth is not
offered). User names and passwords are limited to 255 bytes each (RFC 1929).
SOCKS UDP ASSOCIATE is not implemented.

## Address family

IPv4 and IPv6 are enabled by default. Restrict the outer connection with:

```sh
teleport-client -4 --session-file ~/.config/teleport-client/session.json
teleport-client -6 --session-file ~/.config/teleport-client/session.json
```

## Path MTU discovery and clamping

WireGuard encapsulation adds transport overhead to every packet (60 bytes for IPv4, 80 bytes for IPv6). If the tunnel transmits frames larger than the underlying link MTU, packets are dropped or blackholed without ICMP feedback. Networks with non-standard MTUs (such as 1472-byte IPv6 router advertisements, 1492-byte PPPoE links, or nested VPNs) require MTU clamping to prevent connection stalls.

teleport-client manages tunnel MTU through three mechanisms:

1. Route-aware path discovery: When an endpoint is selected, the client queries the local routing table (`route -n get` on macOS and BSD, or `ip route get` on Linux) to detect the outbound interface MTU. It subtracts encapsulation overhead to calculate the maximum safe tunnel MTU ceiling.
2. Active datagram probing (RFC 8899 DPLPMTUD): To guarantee immediate connectivity, the client starts the tunnel with a baseline MTU of 1280 bytes. In the background, it sends rate-limited UDP echo probes padded to candidate milestone sizes (1360, 1400, 1420, and 1440 bytes, capped at the discovered route MTU ceiling) to the UniFi console. When a milestone probe receives a valid echo response, the client raises the in-process netstack MTU dynamically without resetting active connections.
3. Explicit MTU configuration: You can override automatic probing by specifying `--mtu <bytes>` or setting the `TELEPORT_MTU` environment variable (allowed range: 1280 to 1500). When manually configured, dynamic probing is disabled and the requested MTU is locked.

## TCP tuning and congestion control

The client runs an in-process gVisor netstack (`internal/tunnet`) for userspace networking. The network stack includes optimizations for high bandwidth-delay product links:

- Buffer sizing: Socket buffers scale up to 6 MiB for sending and 8 MiB for receiving, matching modern VPN profiles and preventing window stalls under high-throughput transfers.
- Congestion control: Cubic congestion control is enabled by default. You can switch to Reno by setting `export TELEPORT_TCP_CONGESTION_CONTROL=reno`. Invalid algorithm names fail immediately at startup with an explanatory error.

## Useful flags

- `--name <name>`: set the Teleport client name.
- `--debug`: enable debug logging.
- `--endpoint <host:port>`: force the WireGuard endpoint.
- `--mtu <bytes>`: set the tunnel MTU (1280 to 1500; defaults to automatic path discovery or `TELEPORT_MTU`). Use this to clamp MTU for restricted transit, PPPoE, or nested VPNs.
- `--turn`: require and use a console TURN relay.
- `--print-config`: print the WireGuard configuration and exit.
- `--socks5 <host:port>`: set the SOCKS5 listen address (default `127.0.0.1:1080`).
- `--socks5-user <name>` / `--socks5-pass <secret>`: require SOCKS5 username/password authentication (both required; the password may come from `TELEPORT_SOCKS5_PASS` when a user is set; default is none). Values are limited to 255 bytes (RFC 1929). The password flag is visible in process listings.

## Environment variables

- `TELEPORT_MTU`: set the tunnel MTU fallback if `--mtu` is omitted (1280 to 1500).
- `TELEPORT_SOCKS5_PASS`: supply the SOCKS5 proxy password when `--socks5-user` is set.
- `TELEPORT_TCP_CONGESTION_CONTROL`: select the userspace TCP congestion control algorithm (`cubic` by default, or `reno`).

## Run as a service

Use the OS service manager to keep the client running. Pair once before you
install a service; the service reads the saved session on every start. Keep
invite URLs and session files out of service definitions.

### macOS (`launchd`)

Build the binary, copy the template, and replace `__USER__` with your account
name.

```sh
mkdir -p ~/.local/bin ~/.config/teleport-client ~/Library/LaunchAgents
go build -o ~/.local/bin/teleport-client .
cp deploy/launchd/com.example.teleport-client.plist \
  ~/Library/LaunchAgents/com.example.teleport-client.plist
sed -i '' "s/__USER__/$(id -un)/g" \
  ~/Library/LaunchAgents/com.example.teleport-client.plist
launchctl bootstrap "gui/$(id -u)" \
  ~/Library/LaunchAgents/com.example.teleport-client.plist
```

The agent starts at login and writes to `~/Library/Logs/teleport-client.log`.
To stop and remove it:

```sh
launchctl bootout "gui/$(id -u)" \
  ~/Library/LaunchAgents/com.example.teleport-client.plist
```

### Linux (`systemd --user`)

Install the binary at the path used by the unit, then enable the per-user
service:

```sh
go build -o teleport-client .
sudo install -m 0755 teleport-client /usr/local/bin/teleport-client
mkdir -p ~/.config/systemd/user ~/.config/teleport-client
cp deploy/systemd/teleport-client.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now teleport-client.service
```

On a server, enable lingering once so this user service starts after boot:

```sh
sudo loginctl enable-linger "$USER"
```

Check the service and follow its logs with:

```sh
systemctl --user status teleport-client.service
journalctl --user -u teleport-client.service -f
```

The unit reads `~/.config/teleport-client/session.json`. Pair with that path,
or change `--session-file` in your copied unit.

## Verification

```sh
go test ./...
go vet ./...
```
