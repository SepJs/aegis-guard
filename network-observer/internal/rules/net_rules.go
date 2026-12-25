package rules

import (
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"time"
)

type NetAlert struct { Rule string; Confidence string; Severity string; Reason string; Category string }

var knownC2Ports = map[uint16]string{
	4444: "Metasploit default", 4445: "Metasploit alt", 1337: "common RAT / RAT handler",
	31337: "Back Orifice", 6666: "common reverse shell", 6667: "IRC botnet C2",
	9001: "Tor / C2 relay", 5555: "Android ADB / RAT",
	8888: "Empire / Covenant C2", 50050: "Cobalt Strike teamserver",
	40056: "Havoc C2", 7443: "Mythic C2", 8081: "Chisel / tunnel proxy",
	2375: "unencrypted Docker daemon API",
}

var shellProcs = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "fish": true, "ksh": true, "ash": true,
	"powershell": true, "powershell.exe": true, "pwsh": true, "pwsh.exe": true,
	"cmd": true, "cmd.exe": true, "wscript": true, "cscript": true, "mshta": true,
}

var browserProcs = map[string]bool{
	"firefox": true, "firefox-bin": true, "firefox.exe": true,
	"chromium": true, "chromium-browser": true, "chrome": true, "chrome.exe": true,
	"brave": true, "brave.exe": true, "msedge": true, "msedge.exe": true, "opera": true, "opera.exe": true,
}

var lateralPorts = map[uint16]string{
	445: "SMB lateral movement", 3389: "RDP remote desktop", 5985: "WinRM HTTP",
	5986: "WinRM HTTPS", 135: "WMI / DCOM RPC",
}

var legitimateRemoteClients = map[string]bool{
	"remmina": true, "xfreerdp": true, "rdesktop": true, "mstsc.exe": true,
	"smbclient": true, "mount.cifs": true, "gvfsd-smb": true, "finder": true,
	"cloud-init": true, "systemd-networkd": true, "networkmanager": true,
}

type RateTracker struct { mu sync.Mutex; counts map[uint32][]time.Time; window time.Duration; threshold int }

func newRateTracker() *RateTracker { return &RateTracker{counts: make(map[uint32][]time.Time), window: 10 * time.Second, threshold: 60} }

func (r *RateTracker) hit(pid uint32) int {
	r.mu.Lock(); defer r.mu.Unlock()
	now := time.Now(); cutoff := now.Add(-r.window)
	var recent []time.Time
	for _, t := range r.counts[pid] { if t.After(cutoff) { recent = append(recent, t) } }
	recent = append(recent, now)
	r.counts[pid] = recent
	if len(r.counts) > 256 {
		for k, times := range r.counts {
			if k == pid { continue }
			var alive []time.Time
			for _, t := range times { if t.After(cutoff) { alive = append(alive, t) } }
			if len(alive) == 0 {
				delete(r.counts, k)
			} else {
				r.counts[k] = alive
			}
		}
	}
	return len(recent)
}

type BeaconTracker struct {
	mu      sync.Mutex
	history map[string][]int64
}

func newBeaconTracker() *BeaconTracker {
	return &BeaconTracker{history: make(map[string][]int64)}
}

// observe records a callback timestamp (ms) and returns (isBeacon, meanSec, jitterCV).
func (b *BeaconTracker) observe(key string, nowMs int64) (bool, float64, float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.history) > 512 {
		for k, ts := range b.history {
			if len(ts) == 0 || nowMs-ts[len(ts)-1] > 30*60*1000 {
				delete(b.history, k)
			}
		}
		if len(b.history) > 512 {
			b.history = make(map[string][]int64)
		}
	}
	arr := append(b.history[key], nowMs)
	if len(arr) > 16 {
		arr = arr[len(arr)-16:]
	}
	b.history[key] = arr
	if len(arr) < 6 {
		return false, 0, 1
	}
	var sum float64
	n := len(arr) - 1
	intervals := make([]float64, 0, n)
	for i := 1; i < len(arr); i++ {
		d := float64(arr[i] - arr[i-1])
		if d > 0 {
			intervals = append(intervals, d)
			sum += d
		}
	}
	if len(intervals) < 5 {
		return false, 0, 1
	}
	mean := sum / float64(len(intervals))
	if mean < 1000 || mean > 15*60*1000 {
		return false, mean / 1000.0, 1
	}
	var variance float64
	for _, iv := range intervals {
		diff := iv - mean
		variance += diff * diff
	}
	variance /= float64(len(intervals))
	cv := math.Sqrt(variance) / mean
	return cv <= 0.18, mean / 1000.0, cv
}

type NetRuleEngine struct {
	rate          *RateTracker
	beacons       *BeaconTracker
	cooldownMu    sync.Mutex
	alertCooldown map[string]time.Time
}

func New() *NetRuleEngine {
	return &NetRuleEngine{
		rate:          newRateTracker(),
		beacons:       newBeaconTracker(),
		alertCooldown: make(map[string]time.Time),
	}
}

func (e *NetRuleEngine) allowAlert(key string) bool {
	const ttl = 5 * time.Minute
	now := time.Now()
	e.cooldownMu.Lock()
	defer e.cooldownMu.Unlock()
	if e.alertCooldown == nil {
		e.alertCooldown = make(map[string]time.Time)
	}
	if prev, ok := e.alertCooldown[key]; ok && now.Sub(prev) < ttl {
		return false
	}
	if len(e.alertCooldown) > 1024 {
		for k, ts := range e.alertCooldown {
			if now.Sub(ts) >= ttl {
				delete(e.alertCooldown, k)
			}
		}
		if len(e.alertCooldown) > 1024 {
			e.alertCooldown = make(map[string]time.Time)
		}
	}
	e.alertCooldown[key] = now
	return true
}

type ConnInfo struct { PID uint32; Process string; UID uint32; RemoteIP net.IP; RemotePort uint16; LocalPort uint16 }

func (e *NetRuleEngine) Evaluate(c *ConnInfo) *NetAlert {
	if c.RemoteIP == nil || c.RemoteIP.IsLoopback() || c.RemoteIP.IsUnspecified() {
		return nil
	}
	procLower := strings.ToLower(c.Process)
	remoteStr := c.RemoteIP.String()
	var alert *NetAlert

	if label, bad := knownC2Ports[c.RemotePort]; bad {
		alert = &NetAlert{Rule: "NET-001", Confidence: "high", Severity: "high", Reason: fmt.Sprintf("Process '%s' (pid %d) connected to %s:%d (%s).", c.Process, c.PID, remoteStr, c.RemotePort, label), Category: "NET"}
	} else if shellProcs[procLower] && c.RemotePort > 1024 {
		alert = &NetAlert{Rule: "NET-002", Confidence: "high", Severity: "critical", Reason: fmt.Sprintf("Interactive shell '%s' (pid %d) initiated outbound socket to %s:%d.", c.Process, c.PID, remoteStr, c.RemotePort), Category: "NET"}
	} else if remoteStr == "169.254.169.254" && !legitimateRemoteClients[procLower] {
		kind := "Process"
		if browserProcs[procLower] {
			kind = "Browser"
		}
		alert = &NetAlert{Rule: "NET-005", Confidence: "high", Severity: "high", Reason: fmt.Sprintf("%s '%s' (pid %d) accessed cloud metadata endpoint 169.254.169.254 (SSRF).", kind, c.Process, c.PID), Category: "NET"}
	} else if label, isLat := lateralPorts[c.RemotePort]; isLat && !legitimateRemoteClients[procLower] {
		alert = &NetAlert{Rule: "NET-007", Confidence: "medium", Severity: "high", Reason: fmt.Sprintf("Process '%s' (pid %d) opened outbound %s socket to %s:%d.", c.Process, c.PID, label, remoteStr, c.RemotePort), Category: "NET"}
	} else if c.RemotePort == 21 || c.RemotePort == 23 {
		alert = &NetAlert{Rule: "NET-008", Confidence: "medium", Severity: "medium", Reason: fmt.Sprintf("Process '%s' (pid %d) using unencrypted cleartext port %d (%s).", c.Process, c.PID, c.RemotePort, remoteStr), Category: "NET"}
	} else if c.RemotePort != 80 && c.RemotePort != 443 && c.RemotePort != 53 {
		if count := e.rate.hit(c.PID); count >= e.rate.threshold {
			alert = &NetAlert{Rule: "NET-003", Confidence: "high", Severity: "high", Reason: fmt.Sprintf("Process '%s' (pid %d) opened %d non-web connections in 10 seconds — port sweep suspected.", c.Process, c.PID, count), Category: "NET"}
		}
	} else if c.RemotePort == 53 && shellProcs[procLower] {
		alert = &NetAlert{Rule: "NET-006", Confidence: "medium", Severity: "medium", Reason: fmt.Sprintf("Shell '%s' (pid %d) communicating directly over DNS UDP/53.", c.Process, c.PID), Category: "NET"}
	} else if e.beacons != nil && c.RemotePort != 53 {
		bKey := fmt.Sprintf("%s:%d:%s:%d", procLower, c.PID, remoteStr, c.RemotePort)
		if isBeacon, meanSec, cv := e.beacons.observe(bKey, time.Now().UnixMilli()); isBeacon {
			alert = &NetAlert{Rule: "NET-010", Confidence: "high", Severity: "high", Reason: fmt.Sprintf("Periodic C2 beacon detected from '%s' (pid %d) to %s:%d (mean %.1fs, jitter CV=%.3f).", c.Process, c.PID, remoteStr, c.RemotePort, meanSec, cv), Category: "NET"}
		}
	}

	if alert == nil {
		return nil
	}
	key := fmt.Sprintf("%s:%s:%d:%s:%d", alert.Rule, procLower, c.PID, remoteStr, c.RemotePort)
	if !e.allowAlert(key) {
		return nil
	}
	return alert
}
