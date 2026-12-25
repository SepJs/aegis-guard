package inspector

import (
	"bufio"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

type FlowSample struct {
	Protocol   string `json:"protocol"`
	LocalIP    string `json:"local_ip"`
	LocalPort  uint16 `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort uint16 `json:"remote_port"`
	State      string `json:"state"`
	PID        uint32 `json:"pid"`
	Process    string `json:"process"`
	UID        uint32 `json:"uid"`
	BytesTX    uint64 `json:"bytes_tx"`
	BytesRX    uint64 `json:"bytes_rx"`
}

type ArpSample struct {
	IP     string `json:"ip"`
	HWAddr string `json:"hw_addr"`
	Device string `json:"device"`
	Flags  string `json:"flags"`
}

type SnmpCounters struct {
	IPInReceives     uint64  `json:"ip_in_receives"`
	IPOutRequests    uint64  `json:"ip_out_requests"`
	IPInHdrErrors    uint64  `json:"ip_in_hdr_errors"`
	TCPActiveOpens   uint64  `json:"tcp_active_opens"`
	TCPPassiveOpens  uint64  `json:"tcp_passive_opens"`
	TCPCurrEstab     uint64  `json:"tcp_curr_estab"`
	TCPInSegs        uint64  `json:"tcp_in_segs"`
	TCPOutSegs       uint64  `json:"tcp_out_segs"`
	TCPRetransSegs   uint64  `json:"tcp_retrans_segs"`
	TCPAttemptFails  uint64  `json:"tcp_attempt_fails"`
	UDPInDatagrams   uint64  `json:"udp_in_datagrams"`
	UDPOutDatagrams  uint64  `json:"udp_out_datagrams"`
	UDPInErrors      uint64  `json:"udp_in_errors"`
	ICMPInMsgs       uint64  `json:"icmp_in_msgs"`
	ICMPOutMsgs      uint64  `json:"icmp_out_msgs"`
	SegmentsPerSec   float64 `json:"segments_per_sec"`
	RetransRatePct   float64 `json:"retrans_rate_pct"`
}

type FlowFinding struct {
	ID            string `json:"id"`
	Category      string `json:"category"`
	Severity      string `json:"severity"`
	Rule          string `json:"rule"`
	PID           uint32 `json:"pid"`
	Process       string `json:"process"`
	Protocol      string `json:"protocol"`
	SrcEndpoint   string `json:"src_endpoint"`
	DstEndpoint   string `json:"dst_endpoint"`
	State         string `json:"state"`
	Summary       string `json:"summary"`
	SignatureHit  string `json:"signature_hit"`
	ActionTaken   string `json:"action_taken"`
	TsMs          int64  `json:"ts_ms"`
}

type InspectorConfig struct {
	DeepInspection    bool `json:"deep_inspection"`
	SynFloodGuard     bool `json:"syn_flood_guard"`
	PortScanGuard     bool `json:"port_scan_guard"`
	DnsTunnelGuard    bool `json:"dns_tunnel_guard"`
	ArpSpoofGuard     bool `json:"arp_spoof_guard"`
	SynFloodThreshold int  `json:"syn_flood_threshold"`
	PortScanThreshold int  `json:"port_scan_threshold"`
}

type InspectorStats struct {
	EngineSource     string `json:"engine_source"`
	WorkerThreads    int    `json:"worker_threads"`
	PacketsInspected uint64 `json:"packets_inspected"`
	FlowsAnalyzed    uint64 `json:"flows_analyzed"`
	AnomaliesFound   uint64 `json:"anomalies_found"`
	BytesInspected   uint64 `json:"bytes_inspected"`
	ActiveSynRecv    int    `json:"active_syn_recv"`
	LastScanTsMs     int64  `json:"last_scan_ts_ms"`
}

type InspectionSnapshot struct {
	EngineSource        string          `json:"engine_source"`
	GoBridgeConnected   bool            `json:"go_bridge_connected"`
	SnmpCounters        SnmpCounters    `json:"snmp_counters"`
	Stats               InspectorStats  `json:"stats"`
	Config              InspectorConfig `json:"config"`
	FlowFindings        []FlowFinding   `json:"flow_findings"`
	ArpTable            []ArpSample     `json:"arp_table"`
}

var knownC2Ports = map[uint16]string{
	4444:  "Metasploit Handler",
	4445:  "Metasploit Alt Handler",
	1337:  "RAT / C2 Listener",
	31337: "Back Orifice",
	6666:  "Reverse Shell Channel",
	6667:  "IRC Botnet C2",
	9001:  "Tor / C2 Relay",
	8888:  "Empire / Covenant C2",
	5555:  "Android ADB / RAT",
}

var lateralMovePorts = map[uint16]string{
	445:  "SMB / CIFS",
	3389: "RDP",
	5985: "WinRM HTTP",
	5986: "WinRM HTTPS",
	135:  "WMI / DCOM",
}

var interactiveShells = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "fish": true,
	"ksh": true, "ash": true, "nc": true, "ncat": true, "netcat": true,
}

type PacketInspector struct {
	mu           sync.RWMutex
	workers      int
	config       InspectorConfig
	snmp         SnmpCounters
	lastSnmpSegs uint64
	lastSnmpTime time.Time
	hasPrevBytes bool
	prevHostTX   uint64
	prevHostRX   uint64
	findings        []FlowFinding
	arpTable        []ArpSample
	portHistory     map[uint32]map[string]time.Time
	findingCooldown map[string]time.Time

	packetsInspected atomic.Uint64
	flowsAnalyzed    atomic.Uint64
	anomaliesFound   atomic.Uint64
	bytesInspected   atomic.Uint64
	lastSynRecv      atomic.Int64
	lastScanTs       atomic.Int64
}

func (p *PacketInspector) RecordHostBytes(txTotal, rxTotal uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hasPrevBytes {
		p.prevHostTX = txTotal
		p.prevHostRX = rxTotal
		p.hasPrevBytes = true
		return
	}
	var delta uint64
	if txTotal >= p.prevHostTX {
		delta += txTotal - p.prevHostTX
	}
	if rxTotal >= p.prevHostRX {
		delta += rxTotal - p.prevHostRX
	}
	p.prevHostTX = txTotal
	p.prevHostRX = rxTotal
	if delta > 0 {
		p.bytesInspected.Add(delta)
	}
}

func New() *PacketInspector {
	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	return &PacketInspector{
		workers: workers,
		config: InspectorConfig{
			DeepInspection:    true,
			SynFloodGuard:     true,
			PortScanGuard:     true,
			DnsTunnelGuard:    true,
			ArpSpoofGuard:     true,
			SynFloodThreshold: 25,
			PortScanThreshold: 60,
		},
		findings:        make([]FlowFinding, 0, 128),
		portHistory:     make(map[uint32]map[string]time.Time),
		findingCooldown: make(map[string]time.Time),
	}
}

func (p *PacketInspector) GetConfig() InspectorConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.config
}

func (p *PacketInspector) SetConfig(cfg InspectorConfig) InspectorConfig {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cfg.SynFloodThreshold < 5 {
		cfg.SynFloodThreshold = 25
	}
	if cfg.PortScanThreshold < 15 {
		cfg.PortScanThreshold = 60
	}
	p.config = cfg
	return p.config
}

func (p *PacketInspector) InspectSnapshot(flows []FlowSample, arp []ArpSample) []FlowFinding {
	now := time.Now()
	nowMs := now.UnixMilli()
	snmp := p.readSnmpCounters(now)

	cfg := p.GetConfig()
	if !cfg.DeepInspection {
		p.mu.Lock()
		p.snmp = snmp
		p.arpTable = arp
		p.mu.Unlock()
		p.lastScanTs.Store(nowMs)
		return nil
	}

	p.flowsAnalyzed.Add(uint64(len(flows)))
	p.packetsInspected.Store(snmp.TCPInSegs + snmp.TCPOutSegs + snmp.UDPInDatagrams + snmp.UDPOutDatagrams)

	var synRecvCount int
	for _, f := range flows {
		if f.State == "SYN_RECV" {
			synRecvCount++
		}
	}
	p.lastSynRecv.Store(int64(synRecvCount))

	// Fan-out flows across Go worker goroutines
	jobs := make(chan FlowSample, len(flows)+1)
	out := make(chan FlowFinding, len(flows)+4)
	var wg sync.WaitGroup

	workerCount := p.workers
	if len(flows) < workerCount {
		workerCount = len(flows)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				if finding := p.inspectFlowWorker(f, cfg, nowMs); finding != nil {
					out <- *finding
				}
			}
		}()
	}

	for _, f := range flows {
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	close(out)

	var freshFindings []FlowFinding
	for f := range out {
		freshFindings = append(freshFindings, f)
	}

	// SYN-Flood accumulation check
	if cfg.SynFloodGuard && synRecvCount >= cfg.SynFloodThreshold {
		freshFindings = append(freshFindings, FlowFinding{
			ID:           fmt.Sprintf("pkt-syn-%d", nowMs),
			Category:     "SYN_FLOOD_WARNING",
			Severity:     "high",
			Rule:         "PKT-SYN-001",
			PID:          0,
			Process:      "kernel-tcp-stack",
			Protocol:     "TCP",
			SrcEndpoint:  "multiple",
			DstEndpoint:  "host:syn-backlog",
			State:        "SYN_RECV",
			Summary:      fmt.Sprintf("%d concurrent half-open SYN_RECV sockets exceed threshold (%d)", synRecvCount, cfg.SynFloodThreshold),
			SignatureHit: "L4_HALF_OPEN_SYN_BACKLOG",
			ActionTaken:  "RATE_MONITORED",
			TsMs:         nowMs,
		})
	}

	// High TCP retransmission spike check (packet loss / flood / injection interference)
	if snmp.TCPOutSegs > 250 && snmp.RetransRatePct >= 8.0 {
		freshFindings = append(freshFindings, FlowFinding{
			ID:           fmt.Sprintf("pkt-retx-%d", nowMs),
			Category:     "HIGH_RETRANS_ANOMALY",
			Severity:     "medium",
			Rule:         "PKT-TCP-002",
			PID:          0,
			Process:      "kernel-tcp-stack",
			Protocol:     "TCP",
			SrcEndpoint:  "local:tcp",
			DstEndpoint:  "network",
			State:        "ACTIVE",
			Summary:      fmt.Sprintf("Elevated TCP retransmission ratio %.2f%% (%d/%d segments)", snmp.RetransRatePct, snmp.TCPRetransSegs, snmp.TCPOutSegs),
			SignatureHit: "L4_TCP_RETRANS_SPIKE",
			ActionTaken:  "MONITORED",
			TsMs:         nowMs,
		})
	}

	// ARP Duplicate MAC check
	if cfg.ArpSpoofGuard {
		macToIPs := make(map[string][]string)
		for _, a := range arp {
			if a.HWAddr == "" || a.HWAddr == "00:00:00:00:00:00" {
				continue
			}
			macToIPs[a.HWAddr] = append(macToIPs[a.HWAddr], a.IP)
		}
		for mac, ips := range macToIPs {
			if len(ips) > 1 {
				freshFindings = append(freshFindings, FlowFinding{
					ID:           fmt.Sprintf("pkt-arp-%s-%d", mac, nowMs),
					Category:     "ARP_DUPLICATE_MAC",
					Severity:     "high",
					Rule:         "PKT-ARP-001",
					PID:          0,
					Process:      "kernel-arp",
					Protocol:     "ARP",
					SrcEndpoint:  mac,
					DstEndpoint:  strings.Join(ips, ","),
					State:        "ACTIVE",
					Summary:      fmt.Sprintf("ARP table MAC %s maps to multiple IPs: %s", mac, strings.Join(ips, ", ")),
					SignatureHit: "L2_ARP_SPOOF_COLLISION",
					ActionTaken:  "FLAGGED",
					TsMs:         nowMs,
				})
			}
		}
	}

	const findingCooldownDuration = 5 * time.Minute
	var emittedFindings []FlowFinding

	p.mu.Lock()
	p.snmp = snmp
	p.arpTable = arp
	if p.findingCooldown == nil {
		p.findingCooldown = make(map[string]time.Time)
	}
	for _, f := range freshFindings {
		dedupKey := fmt.Sprintf("%s:%s:%d:%s", f.Rule, f.Process, f.PID, f.DstEndpoint)
		if prev, ok := p.findingCooldown[dedupKey]; ok && now.Sub(prev) < findingCooldownDuration {
			continue
		}
		p.findingCooldown[dedupKey] = now
		emittedFindings = append(emittedFindings, f)
	}
	// Bound cooldown map memory
	if len(p.findingCooldown) > 1024 {
		for k, ts := range p.findingCooldown {
			if now.Sub(ts) >= findingCooldownDuration {
				delete(p.findingCooldown, k)
			}
		}
		if len(p.findingCooldown) > 1024 {
			p.findingCooldown = make(map[string]time.Time)
		}
	}
	if len(emittedFindings) > 0 {
		p.anomaliesFound.Add(uint64(len(emittedFindings)))
		p.findings = append(emittedFindings, p.findings...)
		if len(p.findings) > 128 {
			p.findings = p.findings[:128]
		}
	}
	p.mu.Unlock()
	p.lastScanTs.Store(nowMs)

	return emittedFindings
}

func (p *PacketInspector) inspectFlowWorker(f FlowSample, cfg InspectorConfig, nowMs int64) *FlowFinding {
	ip := net.ParseIP(f.RemoteIP)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return nil
	}

	// Known malicious C2 port outside loopback
	if label, ok := knownC2Ports[f.RemotePort]; ok && f.State == "ESTABLISHED" {
		return &FlowFinding{
			ID:           fmt.Sprintf("pkt-c2-%d-%d-%d", f.PID, f.RemotePort, nowMs),
			Category:     "C2_CHANNEL_HIT",
			Severity:     "high",
			Rule:         "PKT-C2-001",
			PID:          f.PID,
			Process:      f.Process,
			Protocol:     strings.ToUpper(f.Protocol),
			SrcEndpoint:  fmt.Sprintf("%s:%d", f.LocalIP, f.LocalPort),
			DstEndpoint:  fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort),
			State:        f.State,
			Summary:      fmt.Sprintf("Process '%s' active connection to %s:%d (%s)", f.Process, f.RemoteIP, f.RemotePort, label),
			SignatureHit: fmt.Sprintf("PORT_SIGNATURE_%d", f.RemotePort),
			ActionTaken:  "ALERTED",
			TsMs:         nowMs,
		}
	}

	// Interactive shell directly owning non-loopback remote socket
	procLower := strings.ToLower(f.Process)
	if interactiveShells[procLower] && f.RemotePort > 1024 && f.State == "ESTABLISHED" {
		return &FlowFinding{
			ID:           fmt.Sprintf("pkt-sh-%d-%d-%d", f.PID, f.RemotePort, nowMs),
			Category:     "SHELL_RAW_SOCKET",
			Severity:     "critical",
			Rule:         "PKT-SH-001",
			PID:          f.PID,
			Process:      f.Process,
			Protocol:     strings.ToUpper(f.Protocol),
			SrcEndpoint:  fmt.Sprintf("%s:%d", f.LocalIP, f.LocalPort),
			DstEndpoint:  fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort),
			State:        f.State,
			Summary:      fmt.Sprintf("Shell binary '%s' (pid %d) directly connected to external endpoint %s:%d", f.Process, f.PID, f.RemoteIP, f.RemotePort),
			SignatureHit: "REVERSE_SHELL_SOCKET_FD",
			ActionTaken:  "CRITICAL_FLAG",
			TsMs:         nowMs,
		}
	}

	// Cloud instance metadata SSRF probe
	if f.RemoteIP == "169.254.169.254" || f.RemoteIP == "100.100.100.200" {
		return &FlowFinding{
			ID:           fmt.Sprintf("pkt-ssrf-%d-%d", f.PID, nowMs),
			Category:     "SSRF_METADATA",
			Severity:     "high",
			Rule:         "NET-005",
			PID:          f.PID,
			Process:      f.Process,
			Protocol:     strings.ToUpper(f.Protocol),
			SrcEndpoint:  fmt.Sprintf("%s:%d", f.LocalIP, f.LocalPort),
			DstEndpoint:  fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort),
			State:        f.State,
			Summary:      fmt.Sprintf("Process '%s' accessed cloud instance metadata IP %s (SSRF risk)", f.Process, f.RemoteIP),
			SignatureHit: "CLOUD_METADATA_SSRF",
			ActionTaken:  "ALERTED",
			TsMs:         nowMs,
		}
	}

	// Unexpected outbound lateral movement ports
	if label, ok := lateralMovePorts[f.RemotePort]; ok && f.State == "ESTABLISHED" {
		if procLower != "remmina" && procLower != "xfreerdp" && procLower != "smbclient" && procLower != "mstsc.exe" {
			return &FlowFinding{
				ID:           fmt.Sprintf("pkt-lat-%d-%d-%d", f.PID, f.RemotePort, nowMs),
				Category:     "LATERAL_MOVEMENT",
				Severity:     "high",
				Rule:         "NET-007",
				PID:          f.PID,
				Process:      f.Process,
				Protocol:     strings.ToUpper(f.Protocol),
				SrcEndpoint:  fmt.Sprintf("%s:%d", f.LocalIP, f.LocalPort),
				DstEndpoint:  fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort),
				State:        f.State,
				Summary:      fmt.Sprintf("Process '%s' established %s session to %s:%d", f.Process, label, f.RemoteIP, f.RemotePort),
				SignatureHit: fmt.Sprintf("LATERAL_PORT_%d", f.RemotePort),
				ActionTaken:  "MONITORED",
				TsMs:         nowMs,
			}
		}
	}

	// Cleartext FTP / Telnet socket
	if (f.RemotePort == 21 || f.RemotePort == 23) && f.State == "ESTABLISHED" {
		return &FlowFinding{
			ID:           fmt.Sprintf("pkt-clr-%d-%d-%d", f.PID, f.RemotePort, nowMs),
			Category:     "CLEARTEXT_PROTOCOL",
			Severity:     "medium",
			Rule:         "NET-008",
			PID:          f.PID,
			Process:      f.Process,
			Protocol:     strings.ToUpper(f.Protocol),
			SrcEndpoint:  fmt.Sprintf("%s:%d", f.LocalIP, f.LocalPort),
			DstEndpoint:  fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort),
			State:        f.State,
			Summary:      fmt.Sprintf("Process '%s' using unencrypted cleartext port %d", f.Process, f.RemotePort),
			SignatureHit: fmt.Sprintf("CLEARTEXT_PORT_%d", f.RemotePort),
			ActionTaken:  "MONITORED",
			TsMs:         nowMs,
		}
	}

	// Sliding-window distinct target sweep detection (excludes standard web clients on 80/443)
	if cfg.PortScanGuard && f.PID > 0 && f.RemotePort != 80 && f.RemotePort != 443 && f.RemotePort != 53 {
		target := fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort)
		now := time.Now()
		cutoff := now.Add(-15 * time.Second)

		p.mu.Lock()
		hist := p.portHistory[f.PID]
		if hist == nil {
			hist = make(map[string]time.Time)
			p.portHistory[f.PID] = hist
		}
		hist[target] = now
		for k, ts := range hist {
			if ts.Before(cutoff) {
				delete(hist, k)
			}
		}
		distinctTargets := len(hist)
		if len(p.portHistory) > 256 {
			for oldPid, oldHist := range p.portHistory {
				for k, ts := range oldHist {
					if ts.Before(cutoff) {
						delete(oldHist, k)
					}
				}
				if len(oldHist) == 0 {
					delete(p.portHistory, oldPid)
				}
			}
		}
		p.mu.Unlock()

		if distinctTargets >= cfg.PortScanThreshold {
			return &FlowFinding{
				ID:           fmt.Sprintf("pkt-scan-%d-%d", f.PID, nowMs),
				Category:     "PORT_SWEEP_DETECTED",
				Severity:     "high",
				Rule:         "PKT-SCAN-001",
				PID:          f.PID,
				Process:      f.Process,
				Protocol:     strings.ToUpper(f.Protocol),
				SrcEndpoint:  fmt.Sprintf("%s:%d", f.LocalIP, f.LocalPort),
				DstEndpoint:  target,
				State:        f.State,
				Summary:      fmt.Sprintf("Process '%s' probed %d distinct non-web endpoints within 15s", f.Process, distinctTargets),
				SignatureHit: "HORIZONTAL_PORT_SWEEP",
				ActionTaken:  "MONITORED",
				TsMs:         nowMs,
			}
		}
	}

	return nil
}

func (p *PacketInspector) AnalyzeDnsDomain(domain string) (bool, float64, string) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return false, 0, ""
	}
	parts := strings.Split(strings.Trim(domain, "."), ".")
	if len(parts) < 3 {
		return false, 0, ""
	}
	sub := parts[0]
	allSub := strings.Join(parts[:len(parts)-2], "")
	ent := shannonEntropyString(allSub)

	hexCount := 0
	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			hexCount++
		}
	}
	isLongHex := len(sub) >= 24 && hexCount == len(sub)
	if isLongHex || len(domain) >= 72 || len(parts) >= 6 || (len(sub) >= 28 && ent >= 3.70) {
		return true, ent, fmt.Sprintf("DNS tunneling suspected: labels=%d fqdn_len=%d sub_len=%d entropy=%.2f", len(parts), len(domain), len(sub), ent)
	}
	return false, ent, ""
}

type UrlAnalysisFactor struct {
	Name   string `json:"name"`
	Impact int    `json:"impact"`
	Desc   string `json:"desc"`
}

type UrlVerdict struct {
	Input              string              `json:"input"`
	NormalizedUrl      string              `json:"normalized_url"`
	Scheme             string              `json:"scheme"`
	Host               string              `json:"host"`
	Port               *int                `json:"port"`
	Path               string              `json:"path"`
	Tld                string              `json:"tld"`
	IsValid            bool                `json:"is_valid"`
	RiskScore          int                 `json:"risk_score"`
	Verdict            string              `json:"verdict"`
	Severity           string              `json:"severity"`
	Category           string              `json:"category"`
	MitreTechnique     string              `json:"mitre_technique"`
	Flags              []string            `json:"flags"`
	Factors            []UrlAnalysisFactor `json:"factors"`
	BrandImpersonation *string             `json:"brand_impersonation"`
	Entropy            float64             `json:"entropy"`
	Recommendation     string              `json:"recommendation"`
	Explanation        string              `json:"explanation"`
}

func (p *PacketInspector) AnalyzeUrl(rawUrl string) UrlVerdict {
	trimmed := strings.TrimSpace(rawUrl)
	refanged := strings.NewReplacer("hxxps://", "https://", "HXXPS://", "https://", "hxxp://", "http://", "HXXP://", "http://", "[.]", ".", "(.)", ".", "[:]", ":").Replace(trimmed)
	lowerRaw := strings.ToLower(refanged)

	if strings.HasPrefix(lowerRaw, "javascript:") || strings.HasPrefix(lowerRaw, "vbscript:") || strings.HasPrefix(lowerRaw, "data:text/html") {
		return UrlVerdict{
			Input: rawUrl, NormalizedUrl: refanged, Scheme: strings.SplitN(lowerRaw, ":", 2)[0],
			Host: "(inline-script-uri)", Path: "", IsValid: true, RiskScore: 92,
			Verdict: "CRITICAL", Severity: "critical", Category: "ScriptInjectionURI",
			MitreTechnique: "Drive-by / Script URI Execution (T1189)",
			Flags:          []string{"DANGEROUS_URI_SCHEME"},
			Factors:        []UrlAnalysisFactor{{Name: "Executable URI Scheme", Impact: 92, Desc: "Inline script URI can execute arbitrary client code"}},
			Entropy:        shannonEntropyString(refanged),
			Recommendation: "Block link immediately; never open inline javascript/data URIs.",
			Explanation:    "Dangerous inline URI scheme detected.",
		}
	}

	withScheme := refanged
	if !strings.Contains(refanged, "://") {
		withScheme = "https://" + refanged
	}
	parsed, err := url.Parse(withScheme)
	if err != nil || parsed.Hostname() == "" {
		return UrlVerdict{
			Input: rawUrl, NormalizedUrl: refanged, IsValid: false, RiskScore: 0,
			Verdict: "SAFE", Severity: "informational", Category: "InvalidURL",
			MitreTechnique: "None", Flags: []string{"INVALID_SYNTAX"}, Factors: []UrlAnalysisFactor{},
			Recommendation: "Provide a valid URL or hostname.",
			Explanation:    "Input could not be parsed as a valid URL.",
		}
	}

	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	var portPtr *int
	if ps := parsed.Port(); ps != "" {
		if pv, convErr := strconv.Atoi(ps); convErr == nil {
			portPtr = &pv
		}
	}
	labels := strings.Split(host, ".")
	isIp := net.ParseIP(host) != nil
	tld := ""
	rootDom := host
	if !isIp && len(labels) >= 2 {
		tld = labels[len(labels)-1]
		rootDom = labels[len(labels)-2] + "." + tld
	}
	ent := math.Round(shannonEntropyString(strings.ReplaceAll(host, ".", ""))*1000) / 1000

	score := 0
	flags := make([]string, 0)
	factors := make([]UrlAnalysisFactor, 0)
	var brandHit *string

	if host == "169.254.169.254" || host == "metadata.google.internal" || host == "100.100.100.200" {
		score += 82
		flags = append(flags, "CLOUD_METADATA_SSRF")
		factors = append(factors, UrlAnalysisFactor{Name: "Cloud Metadata SSRF", Impact: 82, Desc: "Targets cloud instance metadata endpoint"})
	}
	if parsed.User != nil {
		score += 58
		flags = append(flags, "USERINFO_SPOOFING")
		factors = append(factors, UrlAnalysisFactor{Name: "Credential Trap (@ Spoof)", Impact: 58, Desc: "Contains '@' userinfo prefix disguising destination host"})
	}
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if isIp && !isLoopback && host != "169.254.169.254" {
		score += 36
		flags = append(flags, "RAW_IP_HOST")
		factors = append(factors, UrlAnalysisFactor{Name: "Direct IP Host", Impact: 36, Desc: "Connects directly to raw IP without verifiable domain"})
	}
	if strings.Contains(host, "xn--") {
		score += 55
		flags = append(flags, "HOMOGRAPH_PUNYCODE")
		factors = append(factors, UrlAnalysisFactor{Name: "Punycode / Homograph IDN", Impact: 55, Desc: "Internationalized xn-- Punycode domain may mask lookalike glyphs"})
	}
	for _, r := range host {
		if r > 127 && unicode.IsLetter(r) {
			score += 60
			flags = append(flags, "HOMOGRAPH_MIXED_SCRIPT")
			factors = append(factors, UrlAnalysisFactor{Name: "Mixed-Script Unicode Host", Impact: 60, Desc: "Contains non-ASCII script glyphs in hostname"})
			break
		}
	}

	highRiskTlds := map[string]bool{"zip": true, "mov": true, "tk": true, "ml": true, "ga": true, "cf": true, "gq": true, "top": true, "xyz": true, "click": true, "bad": true, "icu": true, "rest": true}
	if tld == "onion" {
		score += 55
		flags = append(flags, "DARKNET_ONION")
		factors = append(factors, UrlAnalysisFactor{Name: "Tor Hidden Service", Impact: 55, Desc: "Uses .onion darknet routing"})
	} else if highRiskTlds[tld] {
		score += 24
		flags = append(flags, "HIGH_RISK_TLD")
		factors = append(factors, UrlAnalysisFactor{Name: "High-Risk TLD", Impact: 24, Desc: fmt.Sprintf("Top-level domain .%s is frequently abused for phishing/C2", tld)})
	}

	shorteners := map[string]bool{"bit.ly": true, "tinyurl.com": true, "t.co": true, "is.gd": true, "rebrand.ly": true, "cutt.ly": true, "rb.gy": true}
	if shorteners[host] || shorteners[rootDom] {
		score += 22
		flags = append(flags, "URL_SHORTENER")
		factors = append(factors, UrlAnalysisFactor{Name: "URL Shortener", Impact: 22, Desc: "Obfuscates final redirect target"})
	}

	pathLower := strings.ToLower(parsed.Path)
	for _, dext := range []string{".pdf.exe", ".doc.exe", ".jpg.exe", ".png.exe", ".pdf.bat", ".txt.sh"} {
		if strings.HasSuffix(pathLower, dext) {
			score += 58
			flags = append(flags, "DOUBLE_EXT_PAYLOAD_URL")
			factors = append(factors, UrlAnalysisFactor{Name: "Double-Extension Masquerade", Impact: 58, Desc: "Path disguises executable behind document extension"})
			break
		}
	}
	for _, eext := range []string{".exe", ".msi", ".ps1", ".bat", ".hta", ".scr", ".sh", ".elf", ".apk", ".lnk"} {
		if strings.HasSuffix(pathLower, eext) {
			score += 34
			flags = append(flags, "EXECUTABLE_PAYLOAD_LINK")
			factors = append(factors, UrlAnalysisFactor{Name: "Direct Executable Download", Impact: 34, Desc: "Serves raw binary or script payload"})
			break
		}
	}
	if scheme == "http" && !isLoopback {
		score += 14
		flags = append(flags, "CLEARTEXT_HTTP")
		factors = append(factors, UrlAnalysisFactor{Name: "Unencrypted HTTP", Impact: 14, Desc: "Link lacks TLS encryption"})
	}
	if !isIp && len(labels) >= 5 {
		score += 18
		flags = append(flags, "DEEP_SUBDOMAIN_CHAIN")
		factors = append(factors, UrlAnalysisFactor{Name: "Deep Subdomain Nesting", Impact: 18, Desc: "5+ DNS labels often abused for brand spoofing"})
	}
	if !isIp && ent >= 3.85 {
		score += 24
		flags = append(flags, "HIGH_HOST_ENTROPY")
		factors = append(factors, UrlAnalysisFactor{Name: "High Hostname Entropy (DGA)", Impact: 24, Desc: fmt.Sprintf("Hostname entropy %.2f suggests DGA infrastructure", ent)})
	}
	if portPtr != nil && *portPtr > 0 && *portPtr <= 65535 {
		if _, bad := knownC2Ports[uint16(*portPtr)]; bad {
			score += 40
			flags = append(flags, "NONSTANDARD_C2_PORT")
			factors = append(factors, UrlAnalysisFactor{Name: "Known C2 Port", Impact: 40, Desc: fmt.Sprintf("Target uses known C2/implant port :%d", *portPtr)})
		}
	}
	if score > 100 {
		score = 100
	}

	verdict := "SAFE"
	sev := "informational"
	if score >= 80 {
		verdict = "CRITICAL"
		sev = "critical"
	} else if score >= 60 {
		verdict = "MALICIOUS"
		sev = "high"
	} else if score >= 30 {
		verdict = "SUSPICIOUS"
		sev = "medium"
	} else if score >= 12 {
		verdict = "LOW_RISK"
		sev = "low"
	}

	rec := "Destination passes URL reputation, homograph, and entropy checks."
	if score >= 60 {
		rec = "BLOCK & DO NOT OPEN: High-confidence phishing, dropper, or C2 URL."
	} else if score >= 30 {
		rec = "CAUTION: Inspect destination in an isolated sandbox before opening."
	}

	return UrlVerdict{
		Input:              rawUrl,
		NormalizedUrl:      refanged,
		Scheme:             scheme,
		Host:               host,
		Port:               portPtr,
		Path:               parsed.Path,
		Tld:                tld,
		IsValid:            true,
		RiskScore:          score,
		Verdict:            verdict,
		Severity:           sev,
		Category:           "URLInspection",
		MitreTechnique:     "Application Layer Protocol (T1071.001)",
		Flags:              flags,
		Factors:            factors,
		BrandImpersonation: brandHit,
		Entropy:            ent,
		Recommendation:     rec,
		Explanation:        fmt.Sprintf("Analyzed '%s' (%s) with %d indicator(s). Risk score: %d/100.", host, strings.ToUpper(scheme), len(factors), score),
	}
}

func (p *PacketInspector) Snapshot() InspectionSnapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()

	findingsCopy := make([]FlowFinding, len(p.findings))
	copy(findingsCopy, p.findings)
	arpCopy := make([]ArpSample, len(p.arpTable))
	copy(arpCopy, p.arpTable)

	return InspectionSnapshot{
		EngineSource:      "GO_PACKET_INSPECTOR_V1",
		GoBridgeConnected: true,
		SnmpCounters:      p.snmp,
		Stats: InspectorStats{
			EngineSource:     "GO_PACKET_INSPECTOR_V1",
			WorkerThreads:    p.workers,
			PacketsInspected: p.packetsInspected.Load(),
			FlowsAnalyzed:    p.flowsAnalyzed.Load(),
			AnomaliesFound:   p.anomaliesFound.Load(),
			BytesInspected:   p.bytesInspected.Load(),
			ActiveSynRecv:    int(p.lastSynRecv.Load()),
			LastScanTsMs:     p.lastScanTs.Load(),
		},
		Config:       p.config,
		FlowFindings: findingsCopy,
		ArpTable:     arpCopy,
	}
}

func (p *PacketInspector) readSnmpCounters(now time.Time) SnmpCounters {
	var c SnmpCounters
	f, err := os.Open("/proc/net/snmp")
	if err != nil {
		return c
	}
	defer f.Close()

	var headers []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		proto := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if headers == nil {
			headers = fields
			continue
		}
		kv := make(map[string]uint64, len(headers))
		for i := 0; i < len(headers) && i < len(fields); i++ {
			v, _ := strconv.ParseUint(fields[i], 10, 64)
			kv[headers[i]] = v
		}
		switch proto {
		case "Ip":
			c.IPInReceives = kv["InReceives"]
			c.IPOutRequests = kv["OutRequests"]
			c.IPInHdrErrors = kv["InHdrErrors"]
		case "Tcp":
			c.TCPActiveOpens = kv["ActiveOpens"]
			c.TCPPassiveOpens = kv["PassiveOpens"]
			c.TCPCurrEstab = kv["CurrEstab"]
			c.TCPInSegs = kv["InSegs"]
			c.TCPOutSegs = kv["OutSegs"]
			c.TCPRetransSegs = kv["RetransSegs"]
			c.TCPAttemptFails = kv["AttemptFails"]
		case "Udp":
			c.UDPInDatagrams = kv["InDatagrams"]
			c.UDPOutDatagrams = kv["OutDatagrams"]
			c.UDPInErrors = kv["InErrors"]
		case "Icmp":
			c.ICMPInMsgs = kv["InMsgs"]
			c.ICMPOutMsgs = kv["OutMsgs"]
		}
		headers = nil
	}

	totalSegs := c.TCPInSegs + c.TCPOutSegs
	if !p.lastSnmpTime.IsZero() {
		dt := now.Sub(p.lastSnmpTime).Seconds()
		if dt > 0.05 && totalSegs >= p.lastSnmpSegs {
			c.SegmentsPerSec = math.Round((float64(totalSegs-p.lastSnmpSegs)/dt)*10) / 10
		}
	}
	if c.TCPOutSegs > 0 {
		c.RetransRatePct = math.Round((float64(c.TCPRetransSegs)/float64(c.TCPOutSegs))*10000) / 100
	}
	p.lastSnmpSegs = totalSegs
	p.lastSnmpTime = now
	return c
}

func shannonEntropyString(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}
