// SPDX-License-Identifier: GPL-3.0-only
// Go accepts native C++ TCP/Noise connections on loopback with Yamux or
// mplex. Each request is served by the C++ archive on a fresh Unix stream.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
	libp2p "github.com/libp2p/go-libp2p"
	mplex "github.com/libp2p/go-libp2p-mplex"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/crypto/pb"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ms "github.com/multiformats/go-multistream"
)

func signedRecord(key *ecdsa.PrivateKey, port uint16, fork []byte, ipv6 bool) string {
	var record enr.Record
	record.SetSeq(1)
	if ipv6 {
		record.Set(enr.IPv6(net.IPv6loopback))
		record.Set(enr.TCP6(port))
	} else {
		record.Set(enr.IPv4{127, 0, 0, 1})
		record.Set(enr.TCP(port))
	}
	record.Set(enr.WithEntry("eth2", fork))
	if err := enode.SignV4(&record, key); err != nil {
		log.Fatal("could not sign loopback ENR")
	}
	node, err := enode.New(enode.ValidSchemes, &record)
	if err != nil {
		log.Fatal("could not verify loopback ENR")
	}
	return node.String()
}

// Number connections by first use. The same peer can reconnect, so the
// remote peer ID alone would not establish reuse across distinct streams.
type requests struct {
	mu      sync.Mutex
	serials map[string]int
	count   int
	local   string
	muxer   protocol.ID
}

func (r *requests) next(conn network.Conn) (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := conn.ID()
	if r.serials[id] == 0 {
		r.serials[id] = len(r.serials) + 1
	}
	r.count++
	return r.count, r.serials[id]
}

func (r *requests) forward(stream network.Stream, method protocol.ID, archive string, trace bool) {
	defer stream.Close()
	conn := stream.Conn()
	state := conn.ConnState()
	key := conn.RemotePublicKey()
	if key == nil || key.Type() != pb.KeyType_Secp256k1 || !conn.RemotePeer().MatchesPublicKey(key) {
		log.Fatal("expected a secp256k1 dialer identity")
	}
	if stream.Protocol() != method || state.Transport != "tcp" || state.Security != noise.ID ||
		state.StreamMultiplexer != r.muxer || conn.Stat().Direction != network.DirInbound ||
		!strings.HasPrefix(conn.RemoteMultiaddr().String(), r.local) || conn.ID() == "" {
		log.Fatal("unexpected inbound libp2p stream")
	}
	socket, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: archive, Net: "unix"})
	if err != nil {
		log.Fatal("cannot open archive socket")
	}
	defer socket.Close()
	deadline := time.Now().Add(time.Minute)
	if stream.SetDeadline(deadline) != nil || socket.SetDeadline(deadline) != nil {
		log.Fatal("cannot set forwarding deadline")
	}
	if err := ms.SelectProtoOrFail(method, socket); err != nil {
		log.Fatal("archive rejected negotiated protocol")
	}

	n, serial := r.next(conn)
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(stream, socket)
		if err == nil {
			err = stream.CloseWrite()
		}
		done <- err
	}()
	// Hash only the request payload after both protocol negotiations.
	var input io.Reader = stream
	digest := sha256.New()
	if trace {
		input = io.TeeReader(stream, digest)
	} else {
		fmt.Println(n, method, serial)
	}
	if _, err := io.Copy(socket, input); err != nil {
		log.Fatal("request forwarding failed")
	}
	if trace {
		fmt.Printf("%d %s %x %d\n", n, method, digest.Sum(nil), serial)
	}
	if socket.CloseWrite() != nil || <-done != nil {
		log.Fatal("archive response forwarding failed")
	}
}

func main() {
	const usage = "libp2p-native ARCHIVE_SOCKET FORK_ID_HEX [--request-hashes] [--mplex | --both] [--ipv6]"
	if len(os.Args) < 3 {
		log.Fatal(usage)
	}
	flags := map[string]bool{"--request-hashes": false, "--mplex": false, "--both": false, "--ipv6": false}
	for _, arg := range os.Args[3:] {
		if seen, known := flags[arg]; !known || seen {
			log.Fatal(usage)
		}
		flags[arg] = true
	}
	if flags["--mplex"] && flags["--both"] {
		log.Fatal(usage)
	}
	trace, ipv6 := flags["--request-hashes"], flags["--ipv6"]
	localTCP := "/ip4/127.0.0.1/tcp/"
	if ipv6 {
		localTCP = "/ip6/::1/tcp/"
	}
	fork, err := hex.DecodeString(strings.TrimPrefix(os.Args[2], "0x"))
	if err != nil || len(fork) != 16 {
		log.Fatal("expected a 16-byte ENR fork ID")
	}
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		log.Fatal("cannot create test identity")
	}
	wrong, err := ethcrypto.GenerateKey()
	if err != nil || key.PublicKey.Equal(&wrong.PublicKey) {
		log.Fatal("cannot create independent test identity")
	}
	identity, err := crypto.UnmarshalSecp256k1PrivateKey(ethcrypto.FromECDSA(key))
	if err != nil {
		log.Fatal("cannot import test identity")
	}
	pub, err := identity.GetPublic().Raw()
	if err != nil || !bytes.Equal(pub, ethcrypto.CompressPubkey(&key.PublicKey)) {
		log.Fatal("ENR identity and libp2p identity differ")
	}
	options := []libp2p.Option{libp2p.Identity(identity), libp2p.ListenAddrStrings(localTCP+"0"),
		libp2p.Transport(tcp.NewTCPTransport), libp2p.Security(noise.ID, noise.New),
		libp2p.DisableRelay(), libp2p.DisableMetrics(), libp2p.DisableIdentifyAddressDiscovery()}
	// Offer mplex first in dual mode to exercise the dialer's Yamux preference.
	if flags["--mplex"] || flags["--both"] {
		options = append(options, libp2p.Muxer(mplex.ID, mplex.DefaultTransport))
	}
	expected := protocol.ID(yamux.ID)
	if flags["--mplex"] {
		expected = mplex.ID
	} else {
		options = append(options, libp2p.Muxer(yamux.ID, yamux.DefaultTransport))
	}
	server, err := libp2p.New(options...)
	if err != nil {
		log.Fatal("cannot start loopback libp2p listener")
	}
	defer server.Close()
	addrs := server.Network().ListenAddresses()
	if len(addrs) != 1 || !strings.HasPrefix(addrs[0].String(), localTCP) {
		log.Fatal("expected a single loopback TCP listener")
	}
	port, err := strconv.ParseUint(strings.TrimPrefix(addrs[0].String(), localTCP), 10, 16)
	if err != nil || port == 0 {
		log.Fatal("missing loopback TCP port")
	}
	r := &requests{serials: make(map[string]int), local: localTCP, muxer: expected}
	for _, name := range []string{"status/1", "status/2", "beacon_blocks_by_range/2", "beacon_blocks_by_root/2",
		"beacon_blocks_by_head/1", "data_column_sidecars_by_root/1", "data_column_sidecars_by_range/1",
		"execution_payload_envelopes_by_range/1", "execution_payload_envelopes_by_root/1",
		"light_client_bootstrap/1", "light_client_updates_by_range/1",
		"light_client_finality_update/1", "light_client_optimistic_update/1"} {
		method := protocol.ID("/eth2/beacon_chain/req/" + name + "/ssz_snappy")
		server.SetStreamHandler(method, func(stream network.Stream) {
			r.forward(stream, method, os.Args[1], trace)
		})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println("ready", server.ID(), signedRecord(key, uint16(port), fork, ipv6),
		signedRecord(wrong, uint16(port), fork, ipv6))
	<-ctx.Done()
}
