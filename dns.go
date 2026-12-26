package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

// Minimal DNS A-record client with wire-format encode/decode and CNAME
// following. Used in iface mode so name resolution also leaves via the
// selected interface instead of the (possibly polluted) system resolver.

var errDNSIDMismatch = errors.New("dns id mismatch")

var defaultDNSServers = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}

func encodeDNSQuery(id uint16, name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(name) > 253 {
		return nil, fmt.Errorf(tr("dns_name_invalid"), name)
	}
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf(tr("dns_label_invalid"), name)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	buf = append(buf, 0, 1) // QTYPE A
	buf = append(buf, 0, 1) // QCLASS IN
	return buf, nil
}

// decodeDNSName reads a possibly compressed name at offset, returns the name
// and the offset just past it in the original stream.
func decodeDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	next := -1
	jumps := 0
	for {
		if offset >= len(msg) {
			return "", 0, errors.New(tr("dns_trunc_name"))
		}
		l := int(msg[offset])
		if l == 0 {
			offset++
			break
		}
		if l&0xC0 == 0xC0 {
			if offset+1 >= len(msg) {
				return "", 0, errors.New(tr("dns_trunc_pointer"))
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if next == -1 {
				next = offset + 2
			}
			offset = ptr
			jumps++
			if jumps > 10 {
				return "", 0, errors.New(tr("dns_pointer_loop"))
			}
			continue
		}
		if l&0xC0 != 0 {
			return "", 0, errors.New(tr("dns_label_type"))
		}
		offset++
		if offset+l > len(msg) {
			return "", 0, errors.New(tr("dns_trunc_label"))
		}
		labels = append(labels, string(msg[offset:offset+l]))
		offset += l
	}
	if next == -1 {
		next = offset
	}
	return strings.Join(labels, "."), next, nil
}

type dnsAnswer struct {
	IPs    []net.IP
	CNAMEs []string
	Rcode  int
}

func parseDNSResponse(msg []byte, wantID uint16) (*dnsAnswer, error) {
	if len(msg) < 12 {
		return nil, errors.New(tr("dns_too_short"))
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	if id != wantID {
		return nil, fmt.Errorf("%w: "+tr("dns_id_mismatch"), errDNSIDMismatch, id, wantID)
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, errors.New(tr("dns_not_response"))
	}
	ans := &dnsAnswer{Rcode: int(flags & 0x000F)}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	offset := 12
	for i := 0; i < qd; i++ {
		_, next, err := decodeDNSName(msg, offset)
		if err != nil {
			return nil, err
		}
		offset = next + 4
		if offset > len(msg) {
			return nil, errors.New(tr("dns_trunc_question"))
		}
	}
	for i := 0; i < an; i++ {
		_, next, err := decodeDNSName(msg, offset)
		if err != nil {
			return nil, err
		}
		offset = next
		if offset+10 > len(msg) {
			return nil, errors.New(tr("dns_trunc_answer"))
		}
		typ := binary.BigEndian.Uint16(msg[offset : offset+2])
		rdlen := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		offset += 10
		if offset+rdlen > len(msg) {
			return nil, errors.New(tr("dns_trunc_rdata"))
		}
		rdata := msg[offset : offset+rdlen]
		switch typ {
		case 1: // A
			if rdlen == 4 {
				ans.IPs = append(ans.IPs, net.IPv4(rdata[0], rdata[1], rdata[2], rdata[3]))
			}
		case 5: // CNAME
			target, _, err := decodeDNSName(msg, offset)
			if err == nil && target != "" {
				ans.CNAMEs = append(ans.CNAMEs, target)
			}
		}
		offset += rdlen
	}
	return ans, nil
}

// isAcceptablePublicIPv4 rejects answers that indicate DNS pollution or a
// fake-IP / split-horizon setup when resolving public feed hosts.
func isAcceptablePublicIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() ||
		ip4.IsLinkLocalMulticast() || ip4.IsMulticast() || ip4.IsUnspecified() {
		return false
	}
	// CGNAT 100.64.0.0/10
	if ip4[0] == 100 && ip4[1]&0xC0 == 0x40 {
		return false
	}
	// fake-IP 198.18.0.0/15
	if ip4[0] == 198 && ip4[1]&0xFE == 0x12 {
		return false
	}
	// Documentation / benchmarking / reserved ranges commonly used as
	// pollution answers.
	if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2 { // 192.0.2.0/24 TEST-NET-1
		return false
	}
	if ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100 { // TEST-NET-2
		return false
	}
	if ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113 { // TEST-NET-3
		return false
	}
	if ip4[0] >= 240 { // reserved / broadcast
		return false
	}
	return true
}

func filterPublicIPv4(ips []net.IP) []net.IP {
	var out []net.IP
	for _, ip := range ips {
		if isAcceptablePublicIPv4(ip) {
			out = append(out, ip.To4())
		}
	}
	return out
}

// bindControl returns a Dialer.Control that pins sockets to iface via
// SO_BINDTODEVICE and (for TCP) clamps MSS to MTU-40 when MTU < 1500.
func bindControl(iface string) func(network, address string, c syscall.RawConn) error {
	mss := 0
	if ifc, err := net.InterfaceByName(iface); err == nil {
		if ifc.MTU > 40 && ifc.MTU < 1500 {
			mss = ifc.MTU - 40
		}
	}
	return func(network, address string, c syscall.RawConn) error {
		var setErr error
		err := c.Control(func(fd uintptr) {
			if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET,
				syscall.SO_BINDTODEVICE, iface); err != nil {
				setErr = fmt.Errorf("SO_BINDTODEVICE %s: %w", iface, err)
				return
			}
			if mss > 0 && strings.HasPrefix(network, "tcp") {
				// Best effort; kernel enforces its own floor.
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP,
					syscall.TCP_MAXSEG, mss)
			}
		})
		if err != nil {
			return err
		}
		return setErr
	}
}

// queryDNSOnce sends one A query to server (host or host:port) bound to iface
// (iface may be "" for unbound, used only in tests/default probe).
func queryDNSOnce(ctx context.Context, server, iface, name string) (*dnsAnswer, error) {
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(server, "53")
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	query, err := encodeDNSQuery(id, name)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 4 * time.Second}
	if iface != "" {
		d.Control = bindControl(iface)
	}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(4 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		ans, err := parseDNSResponse(buf[:n], id)
		if err != nil {
			// Stray packet with wrong ID: keep waiting until deadline.
			if errors.Is(err, errDNSIDMismatch) {
				continue
			}
			return nil, err
		}
		return ans, nil
	}
}

// resolveViaIface resolves name to public IPv4 addresses using DNS servers
// reached through iface, following CNAMEs. Fail-closed: no fallback to the
// system resolver.
func resolveViaIface(ctx context.Context, iface string, servers []string, name string) ([]net.IP, error) {
	if len(servers) == 0 {
		servers = defaultDNSServers
	}
	current := strings.TrimSuffix(name, ".")
	for hop := 0; hop < 6; hop++ {
		var lastErr error
		var answer *dnsAnswer
		for _, srv := range servers {
			ans, err := queryDNSOnce(ctx, srv, iface, current)
			if err != nil {
				lastErr = err
				continue
			}
			if ans.Rcode == 3 {
				return nil, fmt.Errorf(tr("dns_nxdomain"), current)
			}
			if ans.Rcode != 0 {
				lastErr = fmt.Errorf(tr("dns_rcode"), srv, ans.Rcode)
				continue
			}
			answer = ans
			break
		}
		if answer == nil {
			if lastErr == nil {
				lastErr = errors.New(tr("dns_no_server"))
			}
			return nil, fmt.Errorf(tr("dns_resolve_fail"), iface, current, lastErr)
		}
		if ips := filterPublicIPv4(answer.IPs); len(ips) > 0 {
			return ips, nil
		}
		if len(answer.IPs) > 0 {
			return nil, fmt.Errorf(tr("dns_bad_answer"), current, answer.IPs)
		}
		if len(answer.CNAMEs) > 0 {
			current = strings.TrimSuffix(answer.CNAMEs[0], ".")
			continue
		}
		return nil, fmt.Errorf(tr("dns_no_a"), current)
	}
	return nil, fmt.Errorf(tr("dns_cname_loop"), name)
}
