package sshpool

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// LoadAvg represents 1-, 5-, and 15-minute load averages.
type LoadAvg struct {
	Load1  float64 `json:"load1"`
	Load5  float64 `json:"load5"`
	Load15 float64 `json:"load15"`
}

// MemoryUsage represents host memory utilization in bytes.
type MemoryUsage struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

// DiskUsage represents a mounted filesystem's utilization.
type DiskUsage struct {
	Filesystem     string  `json:"filesystem"`
	MountPoint     string  `json:"mount_point"`
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

// HostStatus is a structured snapshot of host uptime, load, memory, and disk usage.
type HostStatus struct {
	Host       string       `json:"host"`
	Hostname   string       `json:"hostname,omitempty"`
	Uptime     string       `json:"uptime"`
	Load       *LoadAvg     `json:"load,omitempty"`
	Memory     *MemoryUsage `json:"memory,omitempty"`
	Disks      []DiskUsage  `json:"disks,omitempty"`
	ExitCode   int          `json:"exit_code"`
	Truncated  bool         `json:"truncated,omitempty"`
	DurationMS int64        `json:"duration_ms"`
}

// Run under LC_ALL=C sh -c so non-English locales and non-POSIX login shells (e.g. csh/tcsh) work consistently.
const statusProbeCommand = `sh -c 'LC_ALL=C; export LC_ALL; ` +
	`printf "__HOSTNAME__\n"; hostname 2>/dev/null || true; ` +
	`printf "__UPTIME__\n"; uptime 2>/dev/null || true; ` +
	`printf "__LOADAVG__\n"; cat /proc/loadavg 2>/dev/null || sysctl -n vm.loadavg 2>/dev/null || true; ` +
	`printf "__MEMINFO__\n"; cat /proc/meminfo 2>/dev/null || free -b 2>/dev/null || true; ` +
	`printf "__DISK__\n"; df -P -k 2>/dev/null || df -k 2>/dev/null || true'`

// HostStatus collects a read-only snapshot of uptime, load, memory, and disk usage.
func (p *Pool) HostStatus(ctx context.Context, host string, timeout time.Duration) (*HostStatus, error) {
	res, err := p.Exec(ctx, host, statusProbeCommand, timeout, 128*1024)
	if err != nil {
		return nil, err
	}
	status := ParseHostStatus(host, res.Stdout)
	status.ExitCode = res.ExitCode
	status.Truncated = res.StdoutTruncated
	status.DurationMS = res.DurationMS
	if res.ExitCode != 0 && status.Hostname == "" && status.Uptime == "" {
		return status, fmt.Errorf("status probe failed on %q with exit code %d", host, res.ExitCode)
	}
	return status, nil
}

// ParseHostStatus parses the output of statusProbeCommand into a HostStatus snapshot.
func ParseHostStatus(host, output string) *HostStatus {
	sections := splitSections(output)
	st := &HostStatus{
		Host:     host,
		Hostname: strings.TrimSpace(sections["HOSTNAME"]),
		Uptime:   strings.TrimSpace(sections["UPTIME"]),
	}

	if load := parseLoadAvg(sections["LOADAVG"]); load != nil {
		st.Load = load
	} else if load := parseLoadFromUptime(st.Uptime); load != nil {
		st.Load = load
	}

	if mem := parseMemory(sections["MEMINFO"]); mem != nil {
		st.Memory = mem
	}

	st.Disks = parseDisks(sections["DISK"])
	return st
}

func splitSections(output string) map[string]string {
	markers := []string{"HOSTNAME", "UPTIME", "LOADAVG", "MEMINFO", "DISK"}
	markerSet := make(map[string]string, len(markers))
	for _, m := range markers {
		markerSet["__"+m+"__"] = m
	}

	sections := make(map[string]string, len(markers))
	var current string
	var buf strings.Builder

	flush := func() {
		if current != "" {
			sections[current] = buf.String()
			buf.Reset()
		}
	}

	for line := range strings.SplitSeq(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		if name, ok := markerSet[strings.TrimSpace(line)]; ok {
			flush()
			current = name
			continue
		}
		if current != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return sections
}

func parseLoadAvg(raw string) *LoadAvg {
	cleaned := strings.Trim(strings.TrimSpace(raw), "{}")
	fields := strings.Fields(cleaned)
	if len(fields) < 3 {
		return nil
	}
	l1, err1 := strconv.ParseFloat(strings.TrimSuffix(fields[0], ","), 64)
	l5, err2 := strconv.ParseFloat(strings.TrimSuffix(fields[1], ","), 64)
	l15, err3 := strconv.ParseFloat(strings.TrimSuffix(fields[2], ","), 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil
	}
	return &LoadAvg{Load1: l1, Load5: l5, Load15: l15}
}

func parseLoadFromUptime(uptime string) *LoadAvg {
	lower := strings.ToLower(uptime)
	idx := strings.Index(lower, "load average")
	if idx < 0 {
		return nil
	}
	part := lower[idx:]
	if colon := strings.IndexByte(part, ':'); colon >= 0 {
		part = part[colon+1:]
	}
	return parseLoadAvg(part)
}

func parseMemory(raw string) *MemoryUsage {
	if strings.Contains(raw, "MemTotal:") {
		return parseProcMemInfo(raw)
	}
	return parseFreeBytes(raw)
}

func parseProcMemInfo(raw string) *MemoryUsage {
	vals := make(map[string]uint64)
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		// /proc/meminfo reports values in KiB.
		vals[key] = n * 1024
	}
	total := vals["MemTotal"]
	if total == 0 {
		return nil
	}
	avail, hasAvail := vals["MemAvailable"]
	if !hasAvail {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	// Clamp unconditionally to guard against containerized /proc/meminfo anomalies.
	avail = min(avail, total)
	used := total - avail
	return &MemoryUsage{
		TotalBytes:     total,
		UsedBytes:      used,
		AvailableBytes: avail,
		UsedPercent:    round2(float64(used) / float64(total) * 100),
	}
}

func parseFreeBytes(raw string) *MemoryUsage {
	availCol := -1
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "total" {
			// Header row does not include the row label ("Mem:"), so values shift by +1.
			for i, col := range fields {
				if strings.EqualFold(col, "available") {
					availCol = i + 1
					break
				}
			}
			continue
		}
		if len(fields) >= 4 && strings.HasPrefix(fields[0], "Mem:") {
			total, err1 := strconv.ParseUint(fields[1], 10, 64)
			used, err2 := strconv.ParseUint(fields[2], 10, 64)
			if err1 != nil || err2 != nil || total == 0 {
				return nil
			}
			var avail uint64
			if availCol >= 0 && availCol < len(fields) {
				if v, err := strconv.ParseUint(fields[availCol], 10, 64); err == nil {
					avail = min(v, total)
				}
			} else if total >= used {
				avail = total - used
			}
			used = min(used, total)
			return &MemoryUsage{
				TotalBytes:     total,
				UsedBytes:      used,
				AvailableBytes: avail,
				UsedPercent:    round2(float64(used) / float64(total) * 100),
			}
		}
	}
	return nil
}

func parseDisks(raw string) []DiskUsage {
	var disks []DiskUsage
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	var pendingFS string

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if i == 0 || trimmed == "" {
			continue // skip header
		}
		fields := strings.Fields(trimmed)
		// Handle wrapped 2-line df output (long filesystem name on line 1, numbers on line 2).
		if len(fields) == 1 {
			pendingFS = fields[0]
			continue
		}
		if pendingFS != "" {
			fields = append([]string{pendingFS}, fields...)
			pendingFS = ""
		}
		if len(fields) < 6 {
			continue
		}
		fs := fields[0]
		if isVirtualFS(fs) {
			continue
		}
		totalKB, err1 := strconv.ParseUint(fields[1], 10, 64)
		usedKB, err2 := strconv.ParseUint(fields[2], 10, 64)
		availKBInt, err3 := strconv.ParseInt(fields[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || totalKB == 0 {
			continue
		}
		var availKB uint64
		if availKBInt > 0 {
			availKB = uint64(availKBInt)
		}
		pct := parsePercent(fields[4], usedKB, totalKB)
		mount := strings.Join(fields[5:], " ")
		disks = append(disks, DiskUsage{
			Filesystem:     fs,
			MountPoint:     mount,
			TotalBytes:     totalKB * 1024,
			UsedBytes:      usedKB * 1024,
			AvailableBytes: availKB * 1024,
			UsedPercent:    pct,
		})
	}
	return disks
}

func isVirtualFS(fs string) bool {
	switch fs {
	case "tmpfs", "devtmpfs", "devfs", "udev", "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "hugetlbfs", "debugfs", "tracefs", "fusectl", "configfs", "pstore", "securityfs", "none":
		return true
	}
	return strings.HasPrefix(fs, "shm")
}

func parsePercent(raw string, used, total uint64) float64 {
	s := strings.TrimSuffix(strings.TrimSpace(raw), "%")
	if v, err := strconv.ParseFloat(s, 64); err == nil {
		return round2(v)
	}
	if total == 0 {
		return 0
	}
	return round2(float64(used) / float64(total) * 100)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// FormatSummary returns a compact single-line human summary for diagnostics.
func (s *HostStatus) FormatSummary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "host=%s", s.Host)
	if s.Load != nil {
		fmt.Fprintf(&b, " load=%.2f,%.2f,%.2f", s.Load.Load1, s.Load.Load5, s.Load.Load15)
	}
	if s.Memory != nil {
		fmt.Fprintf(&b, " mem=%.1f%%", s.Memory.UsedPercent)
	}
	return b.String()
}
