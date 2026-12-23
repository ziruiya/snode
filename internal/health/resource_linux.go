package health

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// readResource reads a best-effort resource snapshot from /proc.
// Anything unreadable stays nil - never a fabricated zero.
func readResource() *Resource {
	r := &Resource{}
	if fds, err := os.ReadDir("/proc/self/fd"); err == nil {
		var st syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &st); err == nil && st.Cur > 0 {
			v := float64(len(fds)) / float64(st.Cur)
			r.FDUseRatio = &v
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail uint64
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				switch f[0] {
				case "MemTotal:":
					total, _ = strconv.ParseUint(f[1], 10, 64)
				case "MemAvailable:":
					avail, _ = strconv.ParseUint(f[1], 10, 64)
				}
			}
		}
		if total > 0 && avail <= total {
			v := 1 - float64(avail)/float64(total)
			r.MemUseRatio = &v
		}
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(raw)); len(f) >= 1 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				r.CPULoad1 = &v
			}
		}
	}
	if raw, err := os.ReadFile("/proc/vmstat"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "oom_kill ") {
				if f := strings.Fields(line); len(f) == 2 {
					if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
						r.OOMKills = &v
					}
				}
			}
		}
	}
	if raw, err := os.ReadFile("/proc/net/snmp"); err == nil {
		content := string(raw)
		// ListenDrops lives in the TcpExt section of
		// /proc/net/netstat, not in /proc/net/snmp (F-N-12-19); feed
		// both files to the parser so the counter is actually read.
		if extra, err := os.ReadFile("/proc/net/netstat"); err == nil {
			content += string(extra)
		}
		r.TCPRetransSegs, r.TCPListenDrop, r.UDPInErrors = parseSNMP(content)
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs("/", &fs); err == nil && fs.Blocks > 0 {
		// Disk use is measured against Bfree, not Bavail (F-N-12-20):
		// Bavail already excludes the root-reserved blocks, so
		// 1-Bavail/Blocks counts the reserve as used and systematically
		// overstates usage. Bfree keeps the reserve on the free side.
		r.DiskUseRatio = diskUseRatio(fs.Blocks, fs.Bfree)
		if fs.Files > 0 {
			iv := 1 - float64(fs.Ffree)/float64(fs.Files)
			r.InodeUseRatio = &iv
		}
	}
	return r
}

// diskUseRatio returns used/total with the root reserve counted as
// free: (blocks-bfree)/blocks. Nil when total is zero.
func diskUseRatio(blocks, bfree uint64) *float64 {
	if blocks == 0 {
		return nil
	}
	v := 1 - float64(bfree)/float64(blocks)
	return &v
}

// parseSNMP extracts Tcp RetransSegs and Udp InErrors from the
// /proc/net/snmp rows, plus TcpExt ListenDrops from /proc/net/netstat
// (F-N-12-19: the counter does not exist in the snmp file at all, so
// reading only that file left TCPListenDrop permanently nil). The
// caller passes both files' contents concatenated. ListenOverflows
// is the fallback when a kernel exports it without ListenDrops.
// Missing counters stay nil.
func parseSNMP(content string) (retrans, listenDrops, udpErr *uint64) {
	lines := strings.Split(content, "\n")
	for i := 0; i+1 < len(lines); i++ {
		head := strings.Fields(lines[i])
		if len(head) < 2 {
			continue
		}
		// Value rows repeat the section name followed by numbers; only
		// treat a line as a header when its second field is a counter
		// name, otherwise the value row would be re-parsed as a header
		// and overwrite the result with nil.
		if _, err := strconv.ParseUint(head[1], 10, 64); err == nil {
			continue
		}
		vals := strings.Fields(lines[i+1])
		get := func(name string) *uint64 {
			for j, h := range head {
				if h == name && j < len(vals) {
					if v, err := strconv.ParseUint(vals[j], 10, 64); err == nil {
						return &v
					}
				}
			}
			return nil
		}
		switch head[0] {
		case "Tcp:":
			retrans = get("RetransSegs")
		case "Udp:":
			udpErr = get("InErrors")
		case "TcpExt:":
			if v := get("ListenDrops"); v != nil {
				listenDrops = v
			} else {
				listenDrops = get("ListenOverflows")
			}
		}
	}
	return retrans, listenDrops, udpErr
}
