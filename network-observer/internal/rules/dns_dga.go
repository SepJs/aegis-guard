package rules

import (
	"fmt"
	"math"
	"strings"
)

// DNSAnalysis summarizes DGA and DNS-tunneling heuristics for a queried domain.
type DNSAnalysis struct {
	Domain       string  `json:"domain"`
	IsSuspicious bool    `json:"is_suspicious"`
	Kind         string  `json:"kind"` // "clean" | "dga" | "tunnel" | "high_risk_tld"
	Score        int     `json:"score"`
	Entropy      float64 `json:"entropy"`
	Reason       string  `json:"reason"`
}

var benignSuffixes = []string{
	".googleapis.com", ".gstatic.com", ".googleusercontent.com",
	".github.com", ".githubusercontent.com", ".npmjs.org",
	".cloudflare.com", ".cloudfront.net", ".amazonaws.com",
	".microsoft.com", ".windowsupdate.com", ".apple.com",
	".icloud.com", ".ubuntu.com", ".debian.org", ".fedoraproject.org",
	".archlinux.org", ".docker.io", ".docker.com", ".local", ".internal",
}

var riskyTLDs = map[string]bool{
	"tk": true, "ml": true, "ga": true, "cf": true, "gq": true,
	"zip": true, "mov": true, "top": true, "xyz": true, "onion": true,
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	ent := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func isConsonant(b byte) bool {
	if b < 'a' || b > 'z' {
		return false
	}
	switch b {
	case 'a', 'e', 'i', 'o', 'u':
		return false
	default:
		return true
	}
}

// AnalyzeDNSDomain evaluates a domain name for DGA generation or DNS tunneling.
func AnalyzeDNSDomain(raw string) DNSAnalysis {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" || !strings.Contains(d, ".") {
		return DNSAnalysis{Domain: d, Kind: "clean"}
	}
	for _, suf := range benignSuffixes {
		if strings.HasSuffix(d, suf) || d == strings.TrimPrefix(suf, ".") {
			return DNSAnalysis{Domain: d, Kind: "clean"}
		}
	}

	labels := strings.Split(d, ".")
	tld := labels[len(labels)-1]
	sub := labels[0]
	maxLabel := 0
	for _, lb := range labels[:len(labels)-1] {
		if len(lb) > maxLabel {
			maxLabel = len(lb)
		}
	}

	ent := shannonEntropy(sub)
	consonants := 0
	digits := 0
	letters := 0
	for i := 0; i < len(sub); i++ {
		b := sub[i]
		if b >= '0' && b <= '9' {
			digits++
		} else if b >= 'a' && b <= 'z' {
			letters++
			if isConsonant(b) {
				consonants++
			}
		}
	}

	consonantRatio := 0.0
	if letters > 0 {
		consonantRatio = float64(consonants) / float64(letters)
	}
	digitRatio := 0.0
	if len(sub) > 0 {
		digitRatio = float64(digits) / float64(len(sub))
	}

	// DNS tunneling: very long encoded subdomain or total FQDN
	if maxLabel >= 48 || len(d) >= 120 {
		return DNSAnalysis{
			Domain:       d,
			IsSuspicious: true,
			Kind:         "tunnel",
			Score:        85,
			Entropy:      ent,
			Reason:       fmt.Sprintf("Oversized DNS label (%d chars, total %d) consistent with DNS tunneling.", maxLabel, len(d)),
		}
	}

	// DGA heuristic: high entropy + consonant/digit heavy label
	if len(sub) >= 12 && ent >= 3.55 && (consonantRatio >= 0.72 || digitRatio >= 0.30) {
		return DNSAnalysis{
			Domain:       d,
			IsSuspicious: true,
			Kind:         "dga",
			Score:        82,
			Entropy:      ent,
			Reason:       fmt.Sprintf("High-entropy label '%s' (H=%.2f, consonants=%.0f%%, digits=%.0f%%) matches DGA pattern.", sub, ent, consonantRatio*100, digitRatio*100),
		}
	}

	if riskyTLDs[tld] && len(sub) >= 10 && ent >= 3.2 {
		return DNSAnalysis{
			Domain:       d,
			IsSuspicious: true,
			Kind:         "high_risk_tld",
			Score:        68,
			Entropy:      ent,
			Reason:       fmt.Sprintf("Elevated entropy label on high-risk TLD '.%s' (H=%.2f).", tld, ent),
		}
	}

	return DNSAnalysis{Domain: d, Kind: "clean", Entropy: ent}
}

// EvaluateDNSQuery emits NET-009 alerts for DGA / DNS-tunneling queries with cooldown deduplication.
func (e *NetRuleEngine) EvaluateDNSQuery(pid uint32, process string, domain string) *NetAlert {
	res := AnalyzeDNSDomain(domain)
	if !res.IsSuspicious {
		return nil
	}
	sev := "medium"
	if res.Score >= 80 {
		sev = "high"
	}
	key := fmt.Sprintf("NET-009:%s:%d:%s", strings.ToLower(process), pid, res.Domain)
	if !e.allowAlert(key) {
		return nil
	}
	return &NetAlert{
		Rule:       "NET-009",
		Confidence: "high",
		Severity:   sev,
		Reason:     fmt.Sprintf("Process '%s' (pid %d) queried %s: %s", process, pid, res.Domain, res.Reason),
		Category:   "DNS",
	}
}
