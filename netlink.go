package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Raw netlink (NETLINK_ROUTE) implementation for temporary oif policy rules.
// No dependency on iproute2 being installed. Only IPv4 is handled: Entware
// feeds and the tunnels in scope are IPv4.

const (
	rtmNewRoute = 24
	rtmDelRoute = 25
	rtmGetRoute = 26
	rtmNewRule  = 32
	rtmDelRule  = 33
	rtmGetRule  = 34

	nlmFRequest = 0x01
	nlmFAck     = 0x04
	nlmFExcl    = 0x200
	nlmFCreate  = 0x400
	nlmFDump    = 0x300 // ROOT|MATCH

	nlmsgError = 2
	nlmsgDone  = 3

	frActToTbl = 1

	fraPriority = 6
	fraTable    = 15
	fraOIFName  = 17

	rtaOIF     = 4
	rtaGateway = 5
	rtaPrefSrc = 7
	rtaTable   = 15

	rtProtStatic  = 4
	rtScopeLink   = 253
	rtScopeUniver = 0
	rtnUnicast    = 1
)

var nlSeq uint32

type nlMessage struct {
	Type  uint16
	Flags uint16
	Seq   uint32
	Body  []byte
}

func nlAlign(n int) int { return (n + 3) &^ 3 }

func buildAttr(typ uint16, payload []byte) []byte {
	buf := make([]byte, nlAlign(4+len(payload)))
	binary.LittleEndian.PutUint16(buf[0:2], uint16(4+len(payload)))
	binary.LittleEndian.PutUint16(buf[2:4], typ)
	copy(buf[4:], payload)
	return buf
}

func attrU32(typ uint16, v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return buildAttr(typ, b[:])
}

func attrString(typ uint16, s string) []byte {
	return buildAttr(typ, append([]byte(s), 0))
}

func parseAttrs(b []byte) map[uint16][]byte {
	attrs := map[uint16][]byte{}
	for len(b) >= 4 {
		l := int(binary.LittleEndian.Uint16(b[0:2]))
		typ := binary.LittleEndian.Uint16(b[2:4])
		if l < 4 || l > len(b) {
			break
		}
		attrs[typ] = b[4:l]
		b = b[nlAlign(l):]
	}
	return attrs
}

func nlTalk(reqType uint16, flags uint16, body []byte) ([]nlMessage, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO,
		&syscall.Timeval{Sec: 5})
	seq := atomic.AddUint32(&nlSeq, 1)
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(16+len(body)))
	binary.LittleEndian.PutUint16(hdr[4:6], reqType)
	binary.LittleEndian.PutUint16(hdr[6:8], flags)
	binary.LittleEndian.PutUint32(hdr[8:12], seq)
	msg := append(hdr, body...)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	var out []nlMessage
	buf := make([]byte, 65536)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("netlink recv: %w", err)
		}
		data := buf[:n]
		for len(data) >= 16 {
			length := int(binary.LittleEndian.Uint32(data[0:4]))
			if length < 16 || length > len(data) {
				return nil, errors.New(tr("netlink_bad_len"))
			}
			typ := binary.LittleEndian.Uint16(data[4:6])
			mflags := binary.LittleEndian.Uint16(data[6:8])
			mseq := binary.LittleEndian.Uint32(data[8:12])
			body := data[16:length]
			if mseq == seq {
				switch typ {
				case nlmsgError:
					if len(body) >= 4 {
						code := int32(binary.LittleEndian.Uint32(body[0:4]))
						if code != 0 {
							return nil, syscall.Errno(-code)
						}
						return out, nil // ACK
					}
					return out, nil
				case nlmsgDone:
					return out, nil
				default:
					cp := make([]byte, len(body))
					copy(cp, body)
					out = append(out, nlMessage{Type: typ, Flags: mflags, Seq: mseq, Body: cp})
					if flags&nlmFDump == 0 {
						return out, nil
					}
				}
			}
			data = data[nlAlign(length):]
		}
	}
}

type fibRule struct {
	Priority uint32
	Table    uint32
	OIFName  string
	Action   uint8
}

func dumpRules() ([]fibRule, error) {
	// fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags
	body := make([]byte, 12)
	body[0] = syscall.AF_INET
	msgs, err := nlTalk(rtmGetRule, nlmFRequest|nlmFDump, body)
	if err != nil {
		return nil, err
	}
	var rules []fibRule
	for _, m := range msgs {
		if len(m.Body) < 12 {
			continue
		}
		r := fibRule{Table: uint32(m.Body[4]), Action: m.Body[7]}
		attrs := parseAttrs(m.Body[12:])
		if v, ok := attrs[fraPriority]; ok && len(v) >= 4 {
			r.Priority = binary.LittleEndian.Uint32(v)
		}
		if v, ok := attrs[fraTable]; ok && len(v) >= 4 {
			r.Table = binary.LittleEndian.Uint32(v)
		}
		if v, ok := attrs[fraOIFName]; ok {
			r.OIFName = strings.TrimRight(string(v), "\x00")
		}
		rules = append(rules, r)
	}
	return rules, nil
}

type routeEntry struct {
	Table   uint32
	DstLen  uint8
	OIF     int
	Gateway net.IP
	PrefSrc net.IP
}

func dumpRoutes() ([]routeEntry, error) {
	// rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags
	body := make([]byte, 12)
	body[0] = syscall.AF_INET
	msgs, err := nlTalk(rtmGetRoute, nlmFRequest|nlmFDump, body)
	if err != nil {
		return nil, err
	}
	var routes []routeEntry
	for _, m := range msgs {
		if len(m.Body) < 12 {
			continue
		}
		r := routeEntry{Table: uint32(m.Body[4]), DstLen: m.Body[1]}
		attrs := parseAttrs(m.Body[12:])
		if v, ok := attrs[rtaTable]; ok && len(v) >= 4 {
			r.Table = binary.LittleEndian.Uint32(v)
		}
		if v, ok := attrs[rtaOIF]; ok && len(v) >= 4 {
			r.OIF = int(binary.LittleEndian.Uint32(v))
		}
		if v, ok := attrs[rtaGateway]; ok && len(v) == 4 {
			r.Gateway = net.IPv4(v[0], v[1], v[2], v[3])
		}
		if v, ok := attrs[rtaPrefSrc]; ok && len(v) == 4 {
			r.PrefSrc = net.IPv4(v[0], v[1], v[2], v[3])
		}
		routes = append(routes, r)
	}
	return routes, nil
}

func ruleBody(priority, table uint32, oif string) []byte {
	body := make([]byte, 12)
	body[0] = syscall.AF_INET
	body[7] = frActToTbl
	body = append(body, attrU32(fraPriority, priority)...)
	body = append(body, attrU32(fraTable, table)...)
	body = append(body, attrString(fraOIFName, oif)...)
	return body
}

func addOIFRule(priority, table uint32, oif string) error {
	_, err := nlTalk(rtmNewRule, nlmFRequest|nlmFAck|nlmFCreate|nlmFExcl,
		ruleBody(priority, table, oif))
	if err != nil {
		return fmt.Errorf(tr("add_oif_fail"), err)
	}
	return nil
}

func delOIFRule(priority, table uint32, oif string) error {
	_, err := nlTalk(rtmDelRule, nlmFRequest|nlmFAck, ruleBody(priority, table, oif))
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return fmt.Errorf(tr("del_oif_fail"), err)
	}
	return nil
}

func routeBody(table uint32, oifIndex int, gateway, prefSrc net.IP) []byte {
	body := make([]byte, 12)
	body[0] = syscall.AF_INET // family
	body[1] = 0               // dst_len (default)
	body[5] = rtProtStatic
	if gateway != nil {
		body[6] = rtScopeUniver
	} else {
		body[6] = rtScopeLink
	}
	body[7] = rtnUnicast
	body = append(body, attrU32(rtaTable, table)...)
	body = append(body, attrU32(rtaOIF, uint32(oifIndex))...)
	if gateway != nil {
		body = append(body, buildAttr(rtaGateway, gateway.To4())...)
	}
	if prefSrc != nil {
		body = append(body, buildAttr(rtaPrefSrc, prefSrc.To4())...)
	}
	return body
}

func addDefaultRoute(table uint32, oifIndex int, gateway, prefSrc net.IP) error {
	_, err := nlTalk(rtmNewRoute, nlmFRequest|nlmFAck|nlmFCreate|nlmFExcl,
		routeBody(table, oifIndex, gateway, prefSrc))
	if err != nil {
		return fmt.Errorf(tr("add_route_fail"), err)
	}
	return nil
}

func delDefaultRoute(table uint32, oifIndex int, gateway, prefSrc net.IP) error {
	_, err := nlTalk(rtmDelRoute, nlmFRequest|nlmFAck,
		routeBody(table, oifIndex, gateway, prefSrc))
	if err != nil {
		if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return fmt.Errorf(tr("del_route_fail"), err)
	}
	return nil
}

// pickFreeRuleSlot scans existing rules/routes and returns an unused
// (priority, table) pair, or an error if the reserved ranges are exhausted.
func pickFreeRuleSlot() (uint32, uint32, error) {
	rules, err := dumpRules()
	if err != nil {
		return 0, 0, err
	}
	routes, err := dumpRoutes()
	if err != nil {
		return 0, 0, err
	}
	usedPref := map[uint32]bool{}
	usedTable := map[uint32]bool{}
	for _, r := range rules {
		usedPref[r.Priority] = true
		usedTable[r.Table] = true
	}
	for _, r := range routes {
		usedTable[r.Table] = true
	}
	var pref, table uint32
	for p := uint32(20000); p < 20100; p++ {
		if !usedPref[p] {
			pref = p
			break
		}
	}
	for t := uint32(20000); t < 20100; t++ {
		if !usedTable[t] {
			table = t
			break
		}
	}
	if pref == 0 || table == 0 {
		return 0, 0, errors.New(tr("rule_slot_full"))
	}
	return pref, table, nil
}

// findGateway returns an existing default-route gateway for the interface
// from any routing table, or nil.
func findGateway(ifaceIndex int) net.IP {
	routes, err := dumpRoutes()
	if err != nil {
		return nil
	}
	for _, r := range routes {
		if r.DstLen == 0 && r.OIF == ifaceIndex && r.Gateway != nil {
			return r.Gateway
		}
	}
	return nil
}

func isPointToPoint(ifc *net.Interface) bool {
	if ifc.Flags&net.FlagPointToPoint != 0 {
		return true
	}
	name := ifc.Name
	if name == "lo" {
		return true // loopback: default dev lo is valid (also used in tests)
	}
	for _, prefix := range []string{"nwg", "wg", "tun", "ppp", "ovpn", "awg"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// tempRouteState is persisted before touching the kernel so a crash or power
// loss can be cleaned up on next start.
type tempRouteState struct {
	Iface    string `json:"iface"`
	Table    uint32 `json:"table"`
	Priority uint32 `json:"priority"`
	Gateway  string `json:"gateway,omitempty"`
	PrefSrc  string `json:"pref_src,omitempty"`
	PID      int    `json:"pid"`
	Created  string `json:"created"`
}

func stateFilePath() string {
	return filepath.Join(dataDir(), "temp-route-state.json")
}

func writeStateFile(st *tempRouteState) error {
	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return err
	}
	data := []byte(fmt.Sprintf(
		`{"iface":%q,"table":%d,"priority":%d,"gateway":%q,"pref_src":%q,"pid":%d,"created":%q}`+"\n",
		st.Iface, st.Table, st.Priority, st.Gateway, st.PrefSrc, st.PID, st.Created))
	tmp := stateFilePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, stateFilePath())
}

func readStateFile() (*tempRouteState, error) {
	data, err := os.ReadFile(stateFilePath())
	if err != nil {
		return nil, err
	}
	var st tempRouteState
	// Small hand parser via encoding/json would need import cycle care; use it.
	if err := jsonUnmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// ownerAlive reports whether pid is a live opkg-via process (PID-reuse safe).
func ownerAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	return strings.Contains(string(cmdline), "opkg-via")
}

func isStaleState(st *tempRouteState, selfPID int, alive func(int) bool) bool {
	if st.PID == selfPID {
		return false
	}
	return !alive(st.PID)
}

// removeTempRoute deletes exactly the rule/route recorded in st and verifies
// they are gone.
func removeTempRoute(st *tempRouteState) error {
	ifc, err := net.InterfaceByName(st.Iface)
	oifIndex := 0
	if err == nil {
		oifIndex = ifc.Index
	}
	var gw, src net.IP
	if st.Gateway != "" {
		gw = net.ParseIP(st.Gateway)
	}
	if st.PrefSrc != "" {
		src = net.ParseIP(st.PrefSrc)
	}
	var firstErr error
	if oifIndex > 0 {
		if err := delDefaultRoute(st.Table, oifIndex, gw, src); err != nil {
			firstErr = err
		}
	}
	if err := delOIFRule(st.Priority, st.Table, st.Iface); err != nil && firstErr == nil {
		firstErr = err
	}
	// Verify disappearance.
	if rules, err := dumpRules(); err == nil {
		for _, r := range rules {
			if r.Priority == st.Priority && r.Table == st.Table && r.OIFName == st.Iface {
				return fmt.Errorf(tr("oif_rule_remains"), st.Priority, st.Table, st.Iface)
			}
		}
	}
	if routes, err := dumpRoutes(); err == nil {
		for _, r := range routes {
			if r.Table == st.Table && r.DstLen == 0 && oifIndex > 0 && r.OIF == oifIndex {
				return fmt.Errorf(tr("temp_route_remains"), st.Table, st.Iface)
			}
		}
	}
	return firstErr
}

// cleanupStaleState removes leftover temp rules whose owner process is dead.
// Returns a human-readable note ("" when nothing to do).
func cleanupStaleState() (string, error) {
	st, err := readStateFile()
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if !isStaleState(st, os.Getpid(), ownerAlive) {
		return fmt.Sprintf(tr("temp_rule_held"), st.PID), nil
	}
	if err := removeTempRoute(st); err != nil {
		return "", err
	}
	_ = os.Remove(stateFilePath())
	return fmt.Sprintf(tr("temp_rule_cleaned"),
		st.Iface, st.Priority, st.Table), nil
}

// egressSession holds temporary kernel state for one operation.
type egressSession struct {
	spec  EgressSpec
	state *tempRouteState // nil when no temp rule was needed
	logf  func(string, ...any)
}

// ensureRoute adds the temporary oif rule + default route for iface mode.
// Call only after a bound probe failed with a routing error.
func (s *egressSession) ensureRoute() error {
	if s.spec.Mode != "iface" || s.state != nil {
		return nil
	}
	ifc, err := net.InterfaceByName(s.spec.Iface)
	if err != nil {
		return fmt.Errorf(tr("iface_not_exist"), s.spec.Iface, err)
	}
	gateway := findGateway(ifc.Index)
	if gateway == nil && !isPointToPoint(ifc) {
		return fmt.Errorf(tr("iface_no_gateway"), s.spec.Iface)
	}
	var prefSrc net.IP
	if ip := ifaceIPv4(s.spec.Iface); ip != "" {
		prefSrc = net.ParseIP(ip)
	}
	pref, table, err := pickFreeRuleSlot()
	if err != nil {
		return err
	}
	st := &tempRouteState{
		Iface: s.spec.Iface, Table: table, Priority: pref,
		PID: os.Getpid(), Created: time.Now().Format(time.RFC3339),
	}
	if gateway != nil {
		st.Gateway = gateway.String()
	}
	if prefSrc != nil {
		st.PrefSrc = prefSrc.String()
	}
	// Record intent before touching the kernel.
	if err := writeStateFile(st); err != nil {
		return err
	}
	if err := addDefaultRoute(table, ifc.Index, gateway, prefSrc); err != nil {
		_ = os.Remove(stateFilePath())
		return err
	}
	if err := addOIFRule(pref, table, s.spec.Iface); err != nil {
		_ = delDefaultRoute(table, ifc.Index, gateway, prefSrc)
		_ = os.Remove(stateFilePath())
		return err
	}
	s.state = st
	s.logf(tr("temp_rule_added"),
		pref, table, s.spec.Iface,
		map[bool]string{true: tr("temp_rule_gateway", st.Gateway), false: ""}[gateway != nil])
	return nil
}

// close removes temporary kernel state and verifies restoration. It logs
// and returns the localized "default restored" report.
func (s *egressSession) close() (string, error) {
	if s.state == nil {
		msg := tr("restored_no_rule")
		s.logf("%s", msg)
		return msg, nil
	}
	st := s.state
	s.state = nil
	err := removeTempRoute(st)
	_ = os.Remove(stateFilePath())
	if err != nil {
		return "", err
	}
	msg := tr("temp_rule_removed")
	s.logf("%s", msg)
	return msg, nil
}

func isRoutingError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	msg := err.Error()
	for _, s := range []string{
		"network is unreachable", "no route to host",
		"cannot assign requested address", "network unreachable",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}
