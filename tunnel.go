package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sinnet3000/teleport-client/internal/tunnet"
	"golang.zx2c4.com/wireguard/device"
)

// tunnelParams collects everything runTunnel needs to bring the WireGuard
// device up over the endpoint negotiateEndpoint selected.
type tunnelParams struct {
	priv                 string
	port                 int
	endpoint             string
	connResp             *apiResponse
	stunSecret           string
	sockets              *udpSockets
	nomination           *nominationTracker
	socks5Addr           string
	socks5Auth           socks5Auth
	debug                bool
	candidateQueue       []string
	candidateTypes       map[string]string
	mtu                  int
	tcpCongestionControl string
}

const (
	wireGuardRecentHandshakeWindow = 3 * time.Minute
	endpointRecoveryInterval       = 15 * time.Second
	endpointRecoveryBudget         = 30 * time.Second

	// privateCandidateHandshakeTimeout covers a private/link-local guess: it's
	// either reachable almost immediately or it's simply not on our LAN.
	privateCandidateHandshakeTimeout = 3 * time.Second
	// candidateHandshakeTimeout covers one WireGuard handshake retry cycle (5s)
	// for a public reflexive/observed candidate.
	candidateHandshakeTimeout = 6 * time.Second
	// relayCandidateHandshakeTimeout gives a TURN relay candidate real patience:
	// relay allocation/permissions and a relayed round trip can legitimately
	// take longer than a direct check-in, and TURN is the intended fallback
	// when direct traversal fails, not just another guess to burn through.
	relayCandidateHandshakeTimeout = 25 * time.Second
	// candidateRetryMaxDuration is a backstop; queue exhaustion is the usual
	// exit. Sized to fit one full relay dwell plus a few fast candidates.
	candidateRetryMaxDuration = 60 * time.Second
)

var errTunnelRenegotiationRequired = errors.New("known WireGuard endpoints exhausted; fresh Teleport negotiation required")

type endpointRecoveryResult struct {
	active   bool
	baseline wireGuardPeerStats
}

type wireGuardPeerStats struct {
	endpoint      string
	lastHandshake time.Time
	rxBytes       uint64
	valid         bool
}

// runTunnel brings up the WireGuard device over the negotiated endpoint,
// starts the SOCKS5 proxy and UDP echo pinger, and retries queued observed or
// advertised candidates on a handshake timeout. It blocks while supervising
// the tunnel and automatically cycles known endpoints after correlated health
// loss; non-recoverable local errors are returned to the caller.
func runTunnel(ctx context.Context, p tunnelParams) error {
	lifecycleCtx, stopLifecycle := context.WithCancel(ctx)
	defer stopLifecycle()

	privHex, err := b64KeyToHex(p.priv)
	if err != nil {
		return err
	}
	peerPubHex, err := b64KeyToHex(p.connResp.ServerInfo.WGPubKey)
	if err != nil {
		return err
	}

	endpointAddr, err := net.ResolveUDPAddr("udp", p.endpoint)
	if err != nil {
		return err
	}
	epStr := endpointAddr.String()

	var deviceAddrs []netip.Addr
	if p.connResp.ServerInfo.TunnelAddr != "" {
		a, err := netip.ParseAddr(p.connResp.ServerInfo.TunnelAddr)
		if err == nil {
			deviceAddrs = append(deviceAddrs, a)
		}
	}
	if p.connResp.ClientIP != "" {
		a, err := netip.ParseAddr(p.connResp.ClientIP)
		if err == nil {
			deviceAddrs = append(deviceAddrs, a)
		}
	}
	var dnsAddrs []netip.Addr
	for _, d := range p.connResp.DNSAddrs {
		a, err := netip.ParseAddr(d)
		if err == nil {
			dnsAddrs = append(dnsAddrs, a)
		}
	}

	manualMTU := p.mtu
	initialMTU := manualMTU
	maxTargetMTU := manualMTU
	if manualMTU == 0 {
		maxTargetMTU = discoverPathMTU(endpointAddr)
		initialMTU = baseTunnelMTU
		appLog.Info("path MTU auto-probing enabled", "baseline_mtu", initialMTU, "target_ceiling", maxTargetMTU)
	} else {
		appLog.Info("path MTU configured", "endpoint", endpointAddr.String(), "mtu", manualMTU)
	}
	var tunOpts []tunnet.Option
	if p.tcpCongestionControl != "" {
		tunOpts = append(tunOpts, tunnet.WithCongestionControl(p.tcpCongestionControl))
		appLog.Info("TCP congestion control override requested", "cc", p.tcpCongestionControl)
	}
	tun, tunnelNet, err := tunnet.CreateNetTUN(deviceAddrs, dnsAddrs, initialMTU, tunOpts...)
	if err != nil {
		return err
	}

	bind := &stunBind{conn4: p.sockets.V4, conn6: p.sockets.V6, stunSecret: p.stunSecret, nomination: p.nomination}
	dev := device.NewDevice(tun, bind, newWireGuardLogger(appLog, p.debug))
	defer dev.Close()
	var workerWG sync.WaitGroup
	defer func() {
		stopLifecycle()
		workerWG.Wait()
	}()

	ipc := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=25\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		privHex, p.port, peerPubHex, epStr)
	if err := dev.IpcSet(ipc); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}
	appLog.Debug("WireGuard device started", "endpoint", p.endpoint)
	renegotiate := make(chan struct{}, 1)
	workerWG.Add(1)
	go func() {
		defer workerWG.Done()
		retryEndpointOnHandshakeTimeout(lifecycleCtx, dev, peerPubHex, p.endpoint, p.candidateQueue, p.candidateTypes, p.nomination, p.sockets, p.stunSecret, renegotiate)
	}()
	echoStopped := make(chan error, 1)
	healthEvents := make(chan udpEchoHealthEvent)
	prober := newPeerMTUProber(initialMTU, maxTargetMTU, manualMTU)
	workerWG.Add(1)
	go func() {
		defer workerWG.Done()
		if err := runUDPEchoPinger(lifecycleCtx, tunnelNet, p.stunSecret, p.connResp.ServerInfo, healthEvents, prober); err != nil {
			echoStopped <- err
		}
	}()
	proxy, err := startSocks5Proxy(p.socks5Addr, p.socks5Auth, tunnelNet)
	if err != nil {
		return err
	}
	defer proxy.Close()

	knownEndpoints := append([]string{p.endpoint}, p.candidateQueue...)
	baseline := readWireGuardPeerStats(dev)
	var recoveryCancel context.CancelFunc
	var recoveryResult <-chan endpointRecoveryResult
	var recoveryStarted time.Time
	defer func() {
		if recoveryCancel != nil {
			recoveryCancel()
		}
	}()
	for {
		select {
		case <-lifecycleCtx.Done():
			return lifecycleCtx.Err()
		case err := <-echoStopped:
			if recoveryCancel != nil {
				recoveryCancel()
			}
			return err
		case result := <-recoveryResult:
			current := readWireGuardPeerStats(dev)
			if !result.active && !wireGuardPathActiveSince(result.baseline, current, time.Now()) {
				return errTunnelRenegotiationRequired
			}
			recoveryCancel()
			recoveryCancel = nil
			recoveryResult = nil
			baseline = current
			appLog.Info("WireGuard progressed during recovery; keeping tunnel up", "recovery_elapsed", time.Since(recoveryStarted).Round(time.Millisecond))
		case <-renegotiate:
			if recoveryCancel != nil {
				recoveryCancel()
			}
			return errTunnelRenegotiationRequired
		case event := <-healthEvents:
			current := readWireGuardPeerStats(dev)
			switch event {
			case udpEchoHealthy:
				baseline = current
				if recoveryCancel != nil {
					recoveryCancel()
					recoveryCancel = nil
					recoveryResult = nil
					appLog.Info("WireGuard tunnel reestablished", "recovery_elapsed", time.Since(recoveryStarted).Round(time.Millisecond))
				}
			case udpEchoStartupFailed:
				appLog.Warn("WireGuard startup endpoints exhausted; requesting fresh Teleport negotiation")
				return errTunnelRenegotiationRequired
			case udpEchoUnhealthy:
				if wireGuardPathActiveSince(baseline, current, time.Now()) {
					appLog.Warn("UDP echo health probe unavailable while WireGuard remains active; keeping tunnel up")
					baseline = current
					continue
				}
				if recoveryCancel == nil {
					appLog.Warn("WireGuard tunnel unhealthy; starting automatic endpoint recovery")
					recoveryStarted = time.Now()
					recoveryCancel, recoveryResult = startWireGuardEndpointRecovery(lifecycleCtx, &workerWG, dev, peerPubHex, current.endpoint, knownEndpoints, p.sockets, p.stunSecret)
				}
			}
		}
	}
}

func startWireGuardEndpointRecovery(parent context.Context, wg *sync.WaitGroup, dev *device.Device, peerPubHex, currentEndpoint string, knownEndpoints []string, sockets *udpSockets, stunSecret string) (context.CancelFunc, <-chan endpointRecoveryResult) {
	recoveryCtx, cancel := context.WithCancel(parent)
	result := make(chan endpointRecoveryResult)
	wg.Add(1)
	go func() {
		defer wg.Done()
		recoverWireGuardEndpoints(recoveryCtx, dev, peerPubHex, currentEndpoint, knownEndpoints, sockets, stunSecret, result)
	}()
	return cancel, result
}

func readWireGuardPeerStats(dev *device.Device) wireGuardPeerStats {
	if dev == nil {
		return wireGuardPeerStats{}
	}
	ipcData, err := dev.IpcGet()
	if err != nil {
		return wireGuardPeerStats{}
	}
	return parseWireGuardPeerStats(ipcData)
}

func parseWireGuardPeerStats(ipcData string) wireGuardPeerStats {
	stats := wireGuardPeerStats{}
	for _, line := range strings.Split(ipcData, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "endpoint":
			stats.endpoint = value
		case "last_handshake_time_sec":
			seconds, err := strconv.ParseInt(value, 10, 64)
			if err == nil && seconds > 0 {
				stats.lastHandshake = time.Unix(seconds, 0)
			}
		case "rx_bytes":
			bytes, err := strconv.ParseUint(value, 10, 64)
			if err == nil {
				stats.rxBytes = bytes
			}
		}
	}
	stats.valid = stats.endpoint != "" || !stats.lastHandshake.IsZero() || stats.rxBytes != 0
	return stats
}

func wireGuardPathActiveSince(baseline, current wireGuardPeerStats, now time.Time) bool {
	if !current.valid {
		return false
	}
	if baseline.valid {
		return current.rxBytes > baseline.rxBytes || current.lastHandshake.After(baseline.lastHandshake)
	}
	return !current.lastHandshake.IsZero() && now.Sub(current.lastHandshake) <= wireGuardRecentHandshakeWindow
}

func recoverWireGuardEndpoints(ctx context.Context, dev *device.Device, peerPubHex, currentEndpoint string, knownEndpoints []string, sockets *udpSockets, stunSecret string, result chan<- endpointRecoveryResult) {
	started := time.Now()
	scan, cancel := context.WithTimeout(ctx, endpointRecoveryBudget)
	defer cancel()

	baseline := readWireGuardPeerStats(dev)
	active := tryKnownEndpoints(scan, buildEndpointRecoveryOrder(currentEndpoint, knownEndpoints), func(endpoint string) {
		baseline = readWireGuardPeerStats(dev)
		if err := switchEndpoint(dev, peerPubHex, endpoint, sockets, stunSecret); err != nil {
			appLog.Warn("automatic endpoint recovery update failed", "endpoint", endpoint, "error", err)
		} else {
			appLog.Warn("automatic endpoint recovery trying candidate", "endpoint", endpoint)
		}
	}, func() bool {
		current := readWireGuardPeerStats(dev)
		return wireGuardPathActiveSince(baseline, current, time.Now())
	})
	deadline, _ := scan.Deadline()
	reason := "list exhausted"
	switch {
	case ctx.Err() != nil:
		reason = "cancelled"
	case active:
		reason = "recovered"
	case !time.Now().Before(deadline):
		reason = "deadline"
	}
	appLog.Info("automatic endpoint recovery scan ended", "reason", reason, "elapsed", time.Since(started).Round(time.Millisecond))
	if ctx.Err() != nil {
		return
	}
	select {
	case result <- endpointRecoveryResult{active: active, baseline: baseline}:
	case <-ctx.Done():
	}
}

// The scan deadline interrupts the current dwell and prevents starting another switch.
func tryKnownEndpoints(ctx context.Context, endpoints []string, attempt func(string), pathActive func() bool) bool {
	deadline, _ := ctx.Deadline()
	for _, endpoint := range endpoints {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		attempt(endpoint)
		dwellFinished := waitForContext(ctx, endpointRecoveryInterval)
		if ctx.Err() == context.Canceled {
			break
		}
		if pathActive() {
			return true
		}
		if !dwellFinished {
			break
		}
	}
	return false
}

func buildEndpointRecoveryOrder(current string, known []string) []string {
	seen := make(map[string]bool, len(known)+1)
	order := make([]string, 0, len(known)+1)
	appendEndpoint := func(endpoint string) {
		if endpoint == "" || seen[endpoint] {
			return
		}
		seen[endpoint] = true
		order = append(order, endpoint)
	}
	appendEndpoint(current)
	for _, endpoint := range known {
		appendEndpoint(endpoint)
	}
	return order
}

// candidateDwell sizes how long a candidate gets before the retry loop moves
// on: TURN relay candidates get relayCandidateHandshakeTimeout (they're the
// intended fallback, not a guess), private/link-local addresses get
// privateCandidateHandshakeTimeout (dead-or-alive almost immediately), and
// everything else (public reflexive/observed) gets candidateHandshakeTimeout.
func candidateDwell(addr string, candidateTypes map[string]string) time.Duration {
	if candidateTypes[addr] == "turn" {
		return relayCandidateHandshakeTimeout
	}
	if isPubliclyRoutableCandidateAddr(addr) {
		return candidateHandshakeTimeout
	}
	return privateCandidateHandshakeTimeout
}

// retryEndpointOnHandshakeTimeout switches the WireGuard peer to the next
// queued candidate if the current endpoint hasn't completed a handshake
// within its candidateDwell, giving up after candidateRetryMaxDuration or
// once the queue is exhausted.
func retryEndpointOnHandshakeTimeout(ctx context.Context, dev *device.Device, peerPubHex, currentEndpoint string, candidateQueue []string, candidateTypes map[string]string, nomination *nominationTracker, sockets *udpSockets, stunSecret string, exhausted chan<- struct{}) {
	queueIdx := 0
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var nominationSelected <-chan struct{}
	if nomination != nil {
		nominationSelected = nomination.selectedCh
	}

	devUpTime := time.Now()
	lastSwitchTime := devUpTime

	for {
		select {
		case <-ctx.Done():
			return
		case <-nominationSelected:
			nominationSelected = nil
			selected := nomination.selectedEndpoint()
			if selected == "" || selected == currentEndpoint {
				continue
			}
			if err := switchEndpoint(dev, peerPubHex, selected, sockets, stunSecret); err == nil {
				appLog.Warn("switching endpoint to late verified nomination", "endpoint", selected)
				currentEndpoint = selected
				lastSwitchTime = time.Now()
				forceHandshakeInitiation(dev, peerPubHex)
			}
		case <-ticker.C:
		}
		ipcData, err := dev.IpcGet()
		if err != nil {
			if time.Since(devUpTime) >= candidateRetryMaxDuration {
				appLog.Warn("endpoint retry stopped", "reason", "timeout reached; WireGuard stats unavailable")
				signalEndpointExhaustion(ctx, exhausted)
				return
			}
			continue
		}

		if !parseWireGuardPeerStats(ipcData).lastHandshake.IsZero() {
			return
		}
		if time.Since(devUpTime) >= candidateRetryMaxDuration {
			appLog.Warn("endpoint retry stopped", "reason", "timeout reached")
			signalEndpointExhaustion(ctx, exhausted)
			return
		}

		if time.Since(lastSwitchTime) >= candidateDwell(currentEndpoint, candidateTypes) {
			nextCandidateAddr, nextIdx, ok := nextEndpointCandidate(candidateQueue, queueIdx, currentEndpoint)
			queueIdx = nextIdx
			if ok {
				if err := switchEndpoint(dev, peerPubHex, nextCandidateAddr, sockets, stunSecret); err == nil {
					appLog.Warn("switching endpoint after handshake timeout", "endpoint", nextCandidateAddr)
					currentEndpoint = nextCandidateAddr
					lastSwitchTime = time.Now()
					forceHandshakeInitiation(dev, peerPubHex)
				}
			} else {
				appLog.Warn("endpoint retry stopped", "reason", "candidate queue exhausted")
				signalEndpointExhaustion(ctx, exhausted)
				return
			}
		}
	}
}

// switchEndpoint probes addr and updates the peer's WireGuard endpoint.
func switchEndpoint(dev *device.Device, peerPubHex, addr string, sockets *udpSockets, stunSecret string) error {
	sendPeerCandidateProbe(sockets, addr, stunSecret)
	ipc := fmt.Sprintf("public_key=%s\nendpoint=%s\n", peerPubHex, addr)
	return dev.IpcSet(ipc)
}

// forceHandshakeInitiation sends a handshake initiation immediately instead
// of waiting for wireguard-go's own retransmitHandshake timer, which runs on
// a fixed 5s+jitter cadence set by the original handshake attempt and is not
// reset by an endpoint switch (device/uapi.go just updates peer.endpoint.val).
// Without this, a short candidateHandshakeTimeout could switch endpoints
// before WireGuard ever sends a packet on the new one. SendHandshakeInitiation
// itself still no-ops if a handshake went out under RekeyTimeout (5s) ago.
func forceHandshakeInitiation(dev *device.Device, peerPubHex string) {
	var pk device.NoisePublicKey
	if err := pk.FromHex(peerPubHex); err != nil {
		return
	}
	if peer := dev.LookupPeer(pk); peer != nil {
		_ = peer.SendHandshakeInitiation(true)
	}
}

func signalEndpointExhaustion(ctx context.Context, exhausted chan<- struct{}) {
	select {
	case exhausted <- struct{}{}:
	case <-ctx.Done():
	}
}

func nextEndpointCandidate(queue []string, start int, current string) (candidate string, next int, ok bool) {
	for start < len(queue) {
		candidate = queue[start]
		start++
		if candidate == "" || candidate == current {
			continue
		}
		return candidate, start, true
	}
	return "", start, false
}
