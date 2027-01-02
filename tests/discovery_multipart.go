// SPDX-License-Identifier: GPL-3.0-only
// Loopback-only go-ethereum v1.14.5 oracle. Geth handles all wire encoding,
// authentication and session state. Each endpoint answers one requester.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common/mclock"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/p2p/discover/v5wire"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
)

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

func require(ok bool, stage string) {
	if !ok {
		log.Fatal("discovery fixture failed at ", stage)
	}
}

func listen() *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice()})
	require(err == nil, "loopback bind")
	return c
}

func identity(db *enode.DB, c *net.UDPConn) (*enode.LocalNode, *ecdsa.PrivateKey) {
	key, err := crypto.GenerateKey()
	require(err == nil, "ephemeral identity")
	node := enode.NewLocalNode(db, key)
	node.SetStaticIP(loopback.AsSlice())
	node.SetFallbackUDP(c.LocalAddr().(*net.UDPAddr).Port)
	return node, key
}

type publicRecord struct {
	ENR      string
	ID       string
	Sequence uint64
}

func record(n *enode.Node) publicRecord {
	return publicRecord{n.String(), "0x" + n.ID().String(), n.Seq()}
}

// The seed advertises a second ID on its own socket and one fresh peer.
// That peer links back to the seed and is the only source of the third
// endpoint. Each step uses geth's real handshake and FINDNODE decoder.
func walk(db *enode.DB, socket *net.UDPConn, first *enode.LocalNode, key *ecdsa.PrivateKey, mode string) {
	neighbor := func(c *net.UDPConn, from *enode.Node) (*enode.LocalNode, *ecdsa.PrivateKey) {
		for i := 0; i < 256; i++ {
			node, k := identity(db, c)
			if enode.LogDist(from.ID(), node.ID()) >= 255 {
				return node, k
			}
		}
		log.Fatal("no loopback neighbor at requested distance")
		return nil, nil
	}
	second, third, leaf := listen(), listen(), listen()
	defer second.Close()
	defer third.Close()
	defer leaf.Close()
	a := first.Node()
	alias, _ := neighbor(socket, a)
	next, nextKey := neighbor(second, a)
	if strings.HasPrefix(mode, "walk-custody-") {
		fork, err := hex.DecodeString(strings.TrimPrefix(mode, "walk-custody-"))
		require(err == nil && len(fork) == 16, "custody fork ID")
		next.Set(enr.WithEntry("eth2", fork))
		next.Set(enr.WithEntry("cgc", uint64(128)))
		next.Set(enr.WithEntry("nfd", [4]byte{}))
		next.Set(enr.TCP(9000))
		mode = "walk-stop"
	}
	b := next.Node()
	last, lastKey := neighbor(third, b)
	c := last.Node()
	tail, _ := neighbor(leaf, c)
	d := tail.Node()
	distances := []uint{0, 255, 256}
	meta := map[string]interface{}{
		"seed":    record(a),
		"records": []publicRecord{record(a), record(alias.Node()), record(b), record(c), record(d)},
	}
	if mode == "walk-stale" {
		next.Set(enr.WithEntry("fixture", uint64(1)))
		meta["newer"] = record(next.Node())
	}
	require(json.NewEncoder(os.Stdout).Encode(meta) == nil, "walk announcement")
	serve(socket, first, key, "complete", a, []*enode.Node{a, alias.Node(), b}, distances)
	if mode == "walk-stop" || mode == "walk-stale" {
		return
	}
	reply := "complete"
	if mode == "walk-short" {
		reply = "short"
	}
	serve(second, next, nextKey, reply, b, []*enode.Node{b, c, a}, distances)
	if mode == "walk-three" {
		serve(third, last, lastKey, "complete", c, []*enode.Node{c, b, d}, distances)
	}
}

func main() {
	require(len(os.Args) == 2, "mode")
	mode := os.Args[1]
	db, err := enode.OpenDB("")
	require(err == nil, "memory store")
	defer db.Close()
	c := listen()
	defer c.Close()
	local, key := identity(db, c)
	if strings.HasPrefix(mode, "walk-") {
		walk(db, c, local, key, mode)
		return
	}
	seed := local.Node()
	// Publish a newer signed self record at the same UDP address.
	if mode != "relays" && mode != "conflict" {
		local.Set(enr.WithEntry("fixture", uint64(1)))
	}
	self := local.Node()
	if mode == "conflict" {
		// Same signer and sequence as the supplied seed, different signed port.
		other := listen()
		defer other.Close()
		r := seed.Record()
		r.Set(enr.UDP(other.LocalAddr().(*net.UDPAddr).Port))
		r.SetSeq(seed.Seq())
		require(enode.SignV4(r, key) == nil, "second signed endpoint")
		self, err = enode.New(enode.ValidSchemes, r)
		require(err == nil && self.ID() == seed.ID() && self.Seq() == seed.Seq() &&
			self.UDP() != seed.UDP(), "conflicting endpoint")
	}
	nodes := []*enode.Node{self}
	seen := map[enode.ID]bool{self.ID(): true}
	distances := []uint{0}
	neighbors := 2
	full := mode == "full" || mode == "overflow" || mode == "six" || mode == "singletons"
	if full {
		distances = []uint{0, 255, 256}
		neighbors = 16
		if mode == "overflow" {
			neighbors++
		}
	}
	// Reserve unused loopback endpoints. Never contact relayed addresses.
	for i := 1; i <= neighbors; i++ {
		relay := listen()
		defer relay.Close()
		for attempt := 0; ; attempt++ {
			require(attempt < 256, "requested distance")
			n, _ := identity(db, relay)
			d := uint(enode.LogDist(self.ID(), n.ID()))
			if seen[n.ID()] {
				continue
			}
			if full {
				// Cover both requested buckets, then accept either one.
				if d < 255 || (i <= 2 && d != distances[i]) {
					continue
				}
			} else {
				if slices.Contains(distances, d) {
					continue
				}
				distances = append(distances, d)
			}
			seen[n.ID()] = true
			nodes = append(nodes, n.Node())
			break
		}
	}
	if mode == "unsolicited" {
		distances = distances[:2]
	} else if mode == "relays" {
		distances = distances[1:]
	}
	records := make([]publicRecord, len(nodes))
	for i, n := range nodes {
		records[i] = record(n)
	}
	meta := map[string]interface{}{
		"seed": record(seed), "distances": distances, "records": records,
	}
	if mode == "conflict" {
		// A second signer advertises the same UDP socket. No packet should
		// reach this listener during the duplicate endpoint checks.
		alias, _ := identity(db, c)
		meta["alias"] = record(alias.Node())
	}
	err = json.NewEncoder(os.Stdout).Encode(meta)
	require(err == nil, "announcement")
	serve(c, local, key, mode, seed, nodes, distances)
}

func serve(c *net.UDPConn, local *enode.LocalNode, key *ecdsa.PrivateKey, mode string,
	seed *enode.Node, nodes []*enode.Node, distances []uint) {
	codec := v5wire.NewCodec(local, key, mclock.System{}, nil)
	require(c.SetDeadline(time.Now().Add(8*time.Second)) == nil, "deadline")
	var remote netip.AddrPort
	var id enode.ID
	receive := func() v5wire.Packet {
		var buf [1281]byte
		n, from, err := c.ReadFromUDPAddrPort(buf[:])
		require(err == nil && n <= 1280 && from.Addr() == loopback, "request")
		src, _, packet, err := codec.Decode(buf[:n], from.String())
		require(err == nil, "decode")
		if !remote.IsValid() {
			id, remote = src, from
		}
		require(src == id && from == remote, "requester")
		return packet
	}
	send := func(packet v5wire.Packet) {
		data, _, err := codec.Encode(id, remote.String(), packet, nil)
		require(err == nil && len(data) <= 1280, "encode")
		n, err := c.WriteToUDPAddrPort(data, remote)
		require(err == nil && n == len(data), "reply")
	}
	first, ok := receive().(*v5wire.Unknown)
	require(ok, "initial message")
	challenge := &v5wire.Whoareyou{Nonce: first.Nonce}
	_, err := rand.Read(challenge.IDNonce[:])
	require(err == nil, "challenge")
	send(challenge)
	ping, ok := receive().(*v5wire.Ping)
	require(ok && len(ping.ReqID) == 8, "ping")
	self := nodes[0]
	seq := self.Seq()
	if mode == "stale-pong" {
		seq = seed.Seq() - 1
	}
	send(&v5wire.Pong{ReqID: ping.ReqID, ENRSeq: seq, ToIP: loopback.AsSlice(), ToPort: remote.Port()})
	if mode == "stale-pong" {
		return
	}
	find, ok := receive().(*v5wire.Findnode)
	require(ok && len(find.ReqID) == 8 && !bytes.Equal(ping.ReqID, find.ReqID) &&
		slices.Equal(find.Distances, distances), "findnode")
	reply := func(total uint8, list ...*enode.Node) {
		batch := &v5wire.Nodes{ReqID: find.ReqID, RespCount: total}
		for _, node := range list {
			batch.Nodes = append(batch.Nodes, node.Record())
		}
		send(batch)
	}
	if len(nodes) > 3 {
		if mode == "six" || mode == "singletons" {
			// Long records can force a packet boundary after three ENRs.
			width := 3
			if mode == "singletons" {
				width = 1
			}
			total := uint8((len(nodes) + width - 1) / width)
			for i := 0; i < len(nodes); i += width {
				reply(total, nodes[i:min(i+width, len(nodes))]...)
			}
			return
		}
		// SigP discv5 sends self separately from the 16-neighbor allowance.
		reply(4, self)
		reply(4, nodes[1:7]...)
		reply(4, nodes[7:13]...)
		reply(4, nodes[13:]...)
		return
	}
	a, b := nodes[1], nodes[2]
	reply(2, a)
	switch mode {
	case "complete", "unsolicited", "conflict":
		reply(2, b, self)
	case "relays", "missing-self":
		reply(2, b)
	case "duplicate":
		reply(2, self, a)
	case "total":
		reply(3, b, self)
	case "stale-self":
		reply(2, b, seed)
	case "wrong-id":
		find.ReqID = ping.ReqID
		reply(2, b, self)
	case "empty":
		reply(2)
	case "short":
		// Hold the endpoint until the requester reaches its own deadline.
		io.Copy(io.Discard, os.Stdin)
	default:
		log.Fatal("unknown discovery mode")
	}
}
