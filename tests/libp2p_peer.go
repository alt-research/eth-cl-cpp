// SPDX-License-Identifier: GPL-3.0-only
// Interoperability test only. Both peers and the TCP transport stay on loopback.
// The C++ requester negotiates on a raw outbound yamux stream. Go's inbound
// host selects a method and opens an independent stream to the C++ archive.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync/atomic"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ms "github.com/multiformats/go-multistream"
)

func forward(stream network.Stream, socket *net.UnixConn) {
	defer socket.Close()
	defer stream.Close()
	deadline := time.Now().Add(time.Minute)
	stream.SetDeadline(deadline)
	socket.SetDeadline(deadline)
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(stream, socket)
		if err == nil {
			err = stream.CloseWrite()
		}
		done <- err
	}()
	_, err := io.Copy(socket, stream)
	if err != nil {
		log.Fatal(err)
	}
	if err = socket.CloseWrite(); err != nil {
		log.Fatal(err)
	}
	if err = <-done; err != nil {
		log.Fatal(err)
	}
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("libp2p-peer LOCAL_SOCKET ARCHIVE_SOCKET")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	options := []libp2p.Option{libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(noise.ID, noise.New), libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.DisableRelay(), libp2p.DisableMetrics(), libp2p.DisableIdentifyAddressDiscovery()}
	server, err := libp2p.New(append(options, libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))...)
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()
	client, err := libp2p.New(append(options, libp2p.NoListenAddrs)...)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	var count atomic.Uint64
	for _, name := range []string{"status/1", "status/2", "beacon_blocks_by_range/2", "beacon_blocks_by_root/2",
		"execution_payload_envelopes_by_range/1", "execution_payload_envelopes_by_root/1"} {
		method := protocol.ID("/eth2/beacon_chain/req/" + name + "/ssz_snappy")
		server.SetStreamHandler(method, func(stream network.Stream) {
			if stream.Protocol() != method {
				log.Fatal("unexpected protocol")
			}
			socket, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Args[2], Net: "unix"})
			if err != nil {
				log.Fatal(err)
			}
			socket.SetDeadline(time.Now().Add(time.Minute))
			if err := ms.SelectProtoOrFail(method, socket); err != nil {
				log.Fatal(err)
			}
			fmt.Println(count.Add(1), method)
			forward(stream, socket)
		})
	}
	if err := client.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()}); err != nil {
		log.Fatal(err)
	}
	connections := client.Network().ConnsToPeer(server.ID())
	if len(connections) != 1 {
		log.Fatal("expected one peer connection")
	}
	conn := connections[0]
	state := conn.ConnState()
	if state.Transport != "tcp" || state.Security != noise.ID || state.StreamMultiplexer != yamux.ID {
		log.Fatalf("unexpected transport %+v", state)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: os.Args[1], Net: "unix"})
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println("ready", state.Transport, state.Security, state.StreamMultiplexer)
	for {
		local, err := listener.AcceptUnix()
		if err != nil {
			log.Fatal(err)
		}
		stream, err := conn.NewStream(ctx)
		if err != nil {
			log.Fatal(err)
		}
		forward(stream, local)
	}
}
