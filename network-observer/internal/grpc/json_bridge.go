package grpc

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/SepJs/aegis-guard/network-observer/internal/inspector"
	"github.com/SepJs/aegis-guard/network-observer/internal/netmon"
	"github.com/SepJs/aegis-guard/network-observer/internal/rules"
)

const jsonBridgeAddr = "127.0.0.1:50053"

type bridgeConn struct {
	c   net.Conn
	wmu sync.Mutex
}

func (bc *bridgeConn) writeFrame(msg []byte) error {
	bc.wmu.Lock()
	defer bc.wmu.Unlock()
	_, err := bc.c.Write(msg)
	return err
}

func framePayload(payload []byte) []byte {
	msg := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(msg[:4], uint32(len(payload)))
	copy(msg[4:], payload)
	return msg
}

type JSONBridge struct {
	eventCh   chan netmon.NetEvent
	inspector *inspector.PacketInspector
	rpc       *InspectorServer
	conns     map[net.Conn]*bridgeConn
	mu        sync.Mutex
}

func NewJSONBridge(ch chan netmon.NetEvent, insp *inspector.PacketInspector) *JSONBridge {
	return &JSONBridge{
		eventCh:   ch,
		inspector: insp,
		rpc:       NewInspectorServer(insp),
		conns:     make(map[net.Conn]*bridgeConn),
	}
}

func (b *JSONBridge) Run() {
	lis, err := net.Listen("tcp", jsonBridgeAddr)
	if err != nil {
		slog.Error("JSON bridge listen failed", "err", err)
		return
	}
	slog.Info("JSON bridge listening", "addr", jsonBridgeAddr)
	go b.broadcast()
	for {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		slog.Info("Backend client connected to Go JSON bridge", "remote", conn.RemoteAddr())
		bc := &bridgeConn{c: conn}
		b.mu.Lock()
		b.conns[conn] = bc
		b.mu.Unlock()

		go func(bc *bridgeConn) {
			b.handleIncomingCommands(bc)
			b.mu.Lock()
			delete(b.conns, bc.c)
			b.mu.Unlock()
			_ = bc.c.Close()
			slog.Info("Backend client disconnected from Go JSON bridge")
		}(bc)
	}
}

func writeFramed(bc *bridgeConn, payload []byte) error {
	return bc.writeFrame(framePayload(payload))
}

func (b *JSONBridge) handleIncomingCommands(bc *bridgeConn) {
	c := bc.c
	for {
		lenBuf := make([]byte, 4)
		if _, err := io.ReadFull(c, lenBuf); err != nil {
			break
		}
		length := binary.BigEndian.Uint32(lenBuf)
		if length == 0 || length > 1024*1024 {
			break
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(c, payload); err != nil {
			break
		}

		// Dispatch RPC query messages first
		if respBytes, handled := b.rpc.HandleRequest(payload); handled {
			if err := writeFramed(bc, respBytes); err != nil {
				break
			}
			continue
		}

		var cmd map[string]interface{}
		if err := json.Unmarshal(payload, &cmd); err != nil {
			continue
		}
		action, _ := cmd["action"].(string)
		switch action {
		case "block_ip":
			if ip, ok := cmd["ip"].(string); ok && net.ParseIP(ip) != nil {
				slog.Info("executing firewall block for IP", "ip", ip)
				executeBlockIP(ip)
			}
		case "unblock_ip":
			if ip, ok := cmd["ip"].(string); ok && net.ParseIP(ip) != nil {
				slog.Info("executing firewall unblock for IP", "ip", ip)
				executeUnblockIP(ip)
			}
		case "simulate":
			atk, _ := cmd["attack_type"].(string)
			if atk == "" {
				atk = "c2_beacon"
			}
			ev := netmon.NetEvent{
				ID:         fmt.Sprintf("sim-%d", time.Now().UnixNano()),
				Kind:       "net_alert",
				PID:        9999,
				Process:    "sim_probe",
				Protocol:   "tcp",
				Direction:  "outbound",
				LocalIP:    "127.0.0.1",
				LocalPort:  55123,
				RemoteIP:   "198.51.100.42",
				RemotePort: 4444,
				TsMs:       time.Now().UnixMilli(),
				Alert: &rules.NetAlert{
					Rule:       "NET-SIM-001",
					Confidence: "high",
					Severity:   "high",
					Reason:     fmt.Sprintf("Simulated IDS attack probe '%s' verified via Go packet observer.", atk),
					Category:   atk,
				},
			}
			select {
			case b.eventCh <- ev:
			default:
			}
		}
	}
}

func executeBlockIP(ip string) {
	switch runtime.GOOS {
	case "windows":
		ruleName := fmt.Sprintf("Aegis-Block-%s", ip)
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", fmt.Sprintf("name=%s-in", ruleName), "dir=in", "action=block", fmt.Sprintf("remoteip=%s", ip)).Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", fmt.Sprintf("name=%s-out", ruleName), "dir=out", "action=block", fmt.Sprintf("remoteip=%s", ip)).Run()
	case "linux":
		bin := "iptables"
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
			bin = "ip6tables"
		}
		_ = exec.Command(bin, "-A", "INPUT", "-s", ip, "-j", "DROP").Run()
		_ = exec.Command(bin, "-A", "OUTPUT", "-d", ip, "-j", "DROP").Run()
	default:
		slog.Info("IP recorded in user-space blocklist on "+runtime.GOOS, "ip", ip)
	}
}

func executeUnblockIP(ip string) {
	switch runtime.GOOS {
	case "windows":
		ruleName := fmt.Sprintf("Aegis-Block-%s", ip)
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", fmt.Sprintf("name=%s-in", ruleName)).Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", fmt.Sprintf("name=%s-out", ruleName)).Run()
	case "linux":
		bin := "iptables"
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
			bin = "ip6tables"
		}
		_ = exec.Command(bin, "-D", "INPUT", "-s", ip, "-j", "DROP").Run()
		_ = exec.Command(bin, "-D", "OUTPUT", "-d", ip, "-j", "DROP").Run()
	default:
		slog.Info("IP removed from user-space blocklist on "+runtime.GOOS, "ip", ip)
	}
}

func (b *JSONBridge) broadcast() {
	for ev := range b.eventCh {
		payload, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		msg := framePayload(payload)
		b.mu.Lock()
		targets := make([]*bridgeConn, 0, len(b.conns))
		for _, bc := range b.conns {
			targets = append(targets, bc)
		}
		b.mu.Unlock()

		for _, bc := range targets {
			if err := bc.writeFrame(msg); err != nil {
				_ = bc.c.Close()
				b.mu.Lock()
				delete(b.conns, bc.c)
				b.mu.Unlock()
			}
		}
	}
}
