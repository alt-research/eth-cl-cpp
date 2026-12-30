// SPDX-License-Identifier: GPL-3.0-only
// A disposable go-ethereum v1.14.5 discovery v5 oracle for discovery_geth.py.
// The only protocol implementation in this process is discover.ListenV5.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/p2p/discover"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/netutil"
)

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// Restrict both directions at the socket boundary, including responses sent
// directly to the requester, independently of geth's routing-table filter.
type localUDP struct {
	*net.UDPConn
	silent   bool
	received atomic.Uint64
}

func (c *localUDP) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDPAddrPort(b)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		if addr.Addr().Unmap() == loopback {
			c.received.Add(1)
			if !c.silent {
				return n, addr, nil
			}
		}
	}
}

func (c *localUDP) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if c.silent || addr.Addr().Unmap() != loopback {
		return 0, errors.New("non-local or disabled send")
	}
	return c.UDPConn.WriteToUDPAddrPort(b, addr)
}

// Record only the names of decoded messages and replies, never packet
// contents or arbitrary log fields. The exact labels are pinned to v1.14.5.
type transcript struct {
	log.Logger
	mu     sync.Mutex
	events []string
}

func (t *transcript) Trace(msg string, _ ...interface{}) {
	switch msg {
	case "<< UNKNOWN/v5", ">> WHOAREYOU/v5", "<< PING/v5", ">> PONG/v5", "<< FINDNODE/v5", ">> NODES/v5":
		t.mu.Lock()
		if len(t.events) < 64 {
			t.events = append(t.events, msg)
		}
		t.mu.Unlock()
	}
}

func serve(silent bool) error {
	db, err := enode.OpenDB("")
	if err != nil {
		return err
	}
	defer db.Close()
	key, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	allowed, err := netutil.ParseNetlist("127.0.0.1/32")
	if err != nil {
		return err
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		return err
	}
	port := sock.LocalAddr().(*net.UDPAddr).Port
	conn := &localUDP{UDPConn: sock, silent: silent}
	local := enode.NewLocalNode(db, key)
	local.SetStaticIP(loopback.AsSlice())
	local.SetFallbackUDP(port)
	trace := &transcript{Logger: log.Root(), events: []string{}}
	server, err := discover.ListenV5(conn, local, discover.Config{
		PrivateKey:      key,
		NetRestrict:     allowed,
		Log:             trace,
		PingInterval:    time.Hour,
		RefreshInterval: time.Hour,
	})
	if err != nil {
		sock.Close()
		return err
	}
	node := server.Self()
	if _, err = fmt.Fprintln(os.Stdout, node.String()); err == nil {
		_, err = io.Copy(io.Discard, os.Stdin)
	}
	server.Close()
	if err != nil {
		return err
	}
	// Shutdown joins the dispatcher before the transcript is read.
	return json.NewEncoder(os.Stdout).Encode(map[string]interface{}{
		"node_id":  "0x" + node.ID().String(),
		"sequence": strconv.FormatUint(node.Seq(), 10),
		"port":     port,
		"received": conn.received.Load(),
		"events":   trace.events,
	})
}

func main() {
	silent := len(os.Args) == 2 && os.Args[1] == "--silent"
	if len(os.Args) > 1 && !silent {
		fmt.Fprintln(os.Stderr, "usage: discovery-geth [--silent]")
		os.Exit(2)
	}
	if err := serve(silent); err != nil {
		fmt.Fprintln(os.Stderr, "geth loopback discovery fixture failed")
		os.Exit(1)
	}
}
