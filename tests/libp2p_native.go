// SPDX-License-Identifier: GPL-3.0-only
// Go accepts native C++ TCP/Noise connections on loopback with Yamux or
// mplex. Each request is served by the C++ archive on a fresh Unix stream.
// Optional mesh mode adds a pair of unidirectional GossipSub streams.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
	"github.com/golang/snappy"
	libp2p "github.com/libp2p/go-libp2p"
	mplex "github.com/libp2p/go-libp2p-mplex"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	pspb "github.com/libp2p/go-libp2p-pubsub/pb"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/crypto/pb"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	idpb "github.com/libp2p/go-libp2p/p2p/protocol/identify/pb"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ms "github.com/multiformats/go-multistream"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	identify = "/ipfs/id/1.0.0"
	echo     = "/ipfs/ping/1.0.0"
	req      = "/eth2/beacon_chain/req/"
	codec    = "/ssz_snappy"
	status1  = req + "status/1" + codec
	status2  = req + "status/2" + codec
	ping     = req + "ping/1" + codec
	meta2    = req + "metadata/2" + codec
	meta3    = req + "metadata/3" + codec
	meta4    = req + "metadata/4" + codec
	mesh     = "/meshsub/1.1.0"
)

func bounded(r io.Reader, limit int, label protocol.ID) []byte {
	raw, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(raw) > limit {
		log.Fatalf("invalid or oversized %s stream: %v", label, err)
	}
	return raw
}

// Use the exact connection that delivered Status. Host.NewStream could
// wait for the background Identify exchange or choose a different connection.
func openStream(ctx context.Context, conn network.Conn, id protocol.ID) network.Stream {
	stream, err := conn.NewStream(ctx)
	if err != nil {
		log.Fatalf("opening reciprocal %s: %v", id, err)
	}
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		log.Fatalf("setting %s deadline: %v", id, err)
	}
	offers := []protocol.ID{id}
	if id == ping {
		// Require a clean 'na' and fallback on this same stream.
		offers = []protocol.ID{req + "ping/99" + codec, id}
	}
	selected, err := ms.SelectOneOf(offers, stream)
	if err != nil || selected != id || stream.SetProtocol(id) != nil {
		log.Fatalf("negotiating reciprocal %s: %v", id, err)
	}
	return stream
}

func roundTrip(ctx context.Context, conn network.Conn, id protocol.ID, body []byte, limit int) []byte {
	stream := openStream(ctx, conn, id)
	defer stream.Close()
	if _, err := io.Copy(stream, bytes.NewReader(body)); err != nil || stream.CloseWrite() != nil {
		log.Fatalf("sending reciprocal %s", id)
	}
	return bounded(stream, limit, id)
}

// Each control message here has a one-byte canonical SSZ length prefix.
// Decode through Go Snappy to check framing and CRC independently of C++.
func decodeControl(id protocol.ID, frame []byte, size int) []byte {
	if len(frame) < 2 || int(frame[0]) != size || len(frame)-1 > snappy.MaxEncodedLen(size) {
		log.Fatalf("wrong SSZ size for %s", id)
	}
	raw := bounded(snappy.NewReader(bytes.NewReader(frame[1:])), size, id)
	if len(raw) != size {
		log.Fatalf("short SSZ body for %s", id)
	}
	return raw
}

// Keep the initial archive response pending until the dialer has served
// all reverse streams, including a crossed Status with its own local view.
func reciprocal(conn network.Conn, id protocol.ID, request, topicDigest []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	size := 84
	protocols := []string{identify, echo, string(id), ping, meta2}
	if id == status2 {
		size = 92
		protocols = append(protocols, meta3)
	}
	status := decodeControl(id, request, size)
	if topicDigest != nil {
		if !bytes.Equal(status[:4], topicDigest) {
			log.Fatal("Status and subscription fork digests differ")
		}
		protocols = append(protocols, mesh)
	}
	raw := roundTrip(ctx, conn, identify, nil, 8192)
	length, n := binary.Uvarint(raw)
	var info idpb.Identify
	if n <= 0 || length != uint64(len(raw)-n) || proto.Unmarshal(raw[n:], &info) != nil {
		log.Fatal("invalid length-delimited Identify message")
	}
	key, err := crypto.MarshalPublicKey(conn.RemotePublicKey())
	if err != nil || !bytes.Equal(info.GetPublicKey(), key) || info.GetAgentVersion() != "eth-cl-cpp/1" {
		log.Fatal("Identify agent or Noise identity mismatch")
	}
	for _, name := range protocols {
		if !slices.Contains(info.GetProtocols(), name) {
			log.Fatalf("Identify did not advertise %s", name)
		}
	}
	if topicDigest != nil {
		announceTopics(ctx, conn, topicDigest)
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil ||
		!bytes.Equal(roundTrip(ctx, conn, echo, challenge, 32), challenge) {
		log.Fatal("wrong libp2p Ping response")
	}

	var wg sync.WaitGroup
	check := func(method protocol.ID, payload, want []byte) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reply := roundTrip(ctx, conn, method, payload, 2+snappy.MaxEncodedLen(len(want)))
			if len(reply) == 0 || reply[0] != 0 ||
				!bytes.Equal(decodeControl(method, reply[1:], len(want)), want) {
				log.Fatalf("wrong reciprocal %s response", method)
			}
		}()
	}
	// Send a nonzero remote sequence. The response must be the dialer's
	// own sequence, consistent with all its advertised Metadata versions.
	var query bytes.Buffer
	query.WriteByte(8)
	w := snappy.NewBufferedWriter(&query)
	if _, err := w.Write(binary.LittleEndian.AppendUint64(nil, 1)); err != nil || w.Close() != nil {
		log.Fatal("could not encode Ethereum Ping")
	}
	check(id, request, status)
	check(ping, query.Bytes(), make([]byte, 8))
	check(meta2, nil, make([]byte, 17))
	if id == status2 {
		check(meta3, nil, make([]byte, 25))
	}
	if slices.Contains(info.GetProtocols(), meta4) {
		izar := make([]byte, 24)
		izar[8] = 1
		check(meta4, nil, izar)
	}
	wg.Wait()
}

func signedRecord(key *ecdsa.PrivateKey, port uint16, fork []byte, ipv6 bool, custody uint64) string {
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
	if custody != 0 {
		// Orb Izar has fixed attnets, no syncnets and no successor fork.
		record.Set(enr.WithEntry("attnets", [8]byte{1}))
		record.Set(enr.WithEntry("cgc", custody))
		record.Set(enr.WithEntry("nfd", [4]byte{}))
	}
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
	mu          sync.Mutex
	serials     map[string]int
	count       int
	local       string
	muxer       protocol.ID
	reciprocal  bool
	topicDigest []byte
}

func (r *requests) next(conn network.Conn) (int, int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := conn.ID()
	first := r.serials[id] == 0
	if first {
		r.serials[id] = len(r.serials) + 1
	}
	r.count++
	return r.count, r.serials[id], first
}

func (r *requests) accept(stream network.Stream, method protocol.ID) (int, int, bool) {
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
	return r.next(conn)
}

func (r *requests) forward(stream network.Stream, method protocol.ID, archive string, trace bool) {
	defer stream.Close()
	conn := stream.Conn()
	n, serial, first := r.accept(stream, method)
	var input io.Reader = stream
	if r.reciprocal && first {
		if method != status1 && method != status2 {
			log.Fatal("reciprocal checks require an initial Status")
		}
		if stream.SetDeadline(time.Now().Add(15*time.Second)) != nil {
			log.Fatal("cannot set initial Status deadline")
		}
		request := bounded(stream, 1+snappy.MaxEncodedLen(92), method)
		reciprocal(conn, method, request, r.topicDigest)
		input = bytes.NewReader(request)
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

	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(stream, socket)
		if err == nil {
			err = stream.CloseWrite()
		}
		done <- err
	}()
	// Hash only the request payload after both protocol negotiations.
	digest := sha256.New()
	if trace {
		input = io.TeeReader(input, digest)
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

// Use the pubsub rpc.proto field numbers to construct an independent
// canonical wire image. A stream frame is a uvarint-sized RPC.
func field(tag protowire.Number, body []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, tag, protowire.BytesType), body)
}

func frame(tag protowire.Number, body []byte) []byte {
	return protowire.AppendBytes(nil, field(tag, body))
}

// A passive range requester has no local subscriptions. Check the inbound
// stream's empty FIN before allowing Status and the other RPCs to complete.
func announceTopics(ctx context.Context, conn network.Conn, digest []byte) {
	stream := openStream(ctx, conn, mesh)
	defer stream.Close()
	sub := func(name string, subscribe byte) []byte {
		topic := []byte(fmt.Sprintf("/eth2/%x/%s/ssz_snappy", digest, name))
		return field(1, append([]byte{8, subscribe}, field(2, topic)...))
	}
	const attestation = "beacon_attestation_0"
	var rpc []byte
	for _, name := range []string{"beacon_block", "beacon_aggregate_and_proof", attestation} {
		rpc = append(rpc, sub(name, 1)...)
	}
	// Split the two-byte length prefix and the body across mux writes.
	join := protowire.AppendBytes(nil, rpc)
	leave := protowire.AppendBytes(nil, sub(attestation, 0))
	mid := len(join) / 2
	for _, part := range [][]byte{join[:1], join[1:mid], join[mid:], leave} {
		if n, err := stream.Write(part); err != nil || n != len(part) {
			log.Fatalf("sending subscription fragment: %v", err)
		}
	}
	if err := stream.CloseWrite(); err != nil {
		log.Fatalf("closing subscription stream: %v", err)
	}
	bounded(stream, 0, mesh)
}

// --mesh files contain raw signed SSZ for the selected topic.
func meshData(file string) []byte {
	f, err := os.Open(file)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	data := bounded(f, 10<<20, mesh)
	if len(data) == 0 {
		log.Fatal("empty mesh publication")
	}
	return snappy.Encode(nil, data)
}

// Observe the peer's actual RPCs. A local join or heartbeat does not prove
// that the C++ subscriber requested a mesh link on this topic.
type topicTrace struct {
	subscribed chan string
	grafted    chan string
}

// Build the map before starting the router. Each topic keeps independent
// evidence even if both subscriptions or GRAFTs arrive in one RPC.
type meshTracer map[string]topicTrace

func (t meshTracer) Trace(event *pspb.TraceEvent) {
	rpc := event.GetRecvRPC()
	if rpc == nil {
		return
	}
	notify := func(ch chan string) {
		select {
		case ch <- string(rpc.GetReceivedFrom()):
		default:
		}
	}
	for _, sub := range rpc.GetMeta().GetSubscription() {
		if trace, ok := t[sub.GetTopic()]; ok && sub.GetSubscribe() {
			notify(trace.subscribed)
		}
	}
	for _, request := range rpc.GetMeta().GetControl().GetGraft() {
		if trace, ok := t[request.GetTopic()]; ok {
			notify(trace.grafted)
		}
	}
}

// Post-Altair IDs include the topic and the decompressed SSZ. Keep invalid
// Snappy in a separate domain and bound allocation before decoding.
func messageID(msg *pspb.Message) string {
	header := [12]byte{}
	body := msg.GetData()
	if size, err := snappy.DecodedLen(body); err == nil && size <= 10<<20 {
		if data, err := snappy.Decode(nil, body); err == nil {
			header[0], body = 1, data
		}
	}
	topic := msg.GetTopic()
	binary.LittleEndian.PutUint64(header[4:], uint64(len(topic)))
	h := sha256.New()
	h.Write(header[:])
	io.WriteString(h, topic)
	h.Write(body)
	return string(h.Sum(nil)[:20])
}

// Use the unmodified go-libp2p-pubsub router from Prysm's module graph
// for positive cases. Wire mutation cases use the manual handler below.
func runRouter(ctx context.Context, server host.Host, names, files []string) {
	trace := make(meshTracer, len(names))
	for _, name := range names {
		trace[name] = topicTrace{make(chan string, 1), make(chan string, 1)}
	}
	ps, err := pubsub.NewGossipSub(ctx, server, pubsub.WithMessageSignaturePolicy(pubsub.StrictNoSign),
		pubsub.WithNoAuthor(), pubsub.WithMessageIdFn(messageID),
		pubsub.WithMaxMessageSize(12<<20), pubsub.WithEventTracer(trace))
	if err != nil {
		log.Fatal(err)
	}
	var topics []*pubsub.Topic
	var subs []*pubsub.Subscription
	for _, name := range names {
		topic, err := ps.Join(name)
		if err != nil {
			log.Fatal(err)
		}
		sub, err := topic.Subscribe()
		if err != nil {
			log.Fatal(err)
		}
		topics = append(topics, topic)
		subs = append(subs, sub)
	}
	go func() {
		for _, sub := range subs {
			defer sub.Cancel()
		}
		wait := func(ch chan string) string {
			select {
			case <-ctx.Done():
				return ""
			case id := <-ch:
				return id
			}
		}
		var id string
		for i, name := range names {
			sub := wait(trace[name].subscribed)
			graft := wait(trace[name].grafted)
			if ctx.Err() != nil {
				return
			}
			peers := topics[i].ListPeers()
			if sub == "" || sub != graft || (i > 0 && sub != id) ||
				len(peers) != 1 || string(peers[0]) != sub {
				log.Fatal("router subscription or GRAFT identity mismatch")
			}
			id = sub
		}
		conns := server.Network().Conns()
		if len(conns) != 1 || string(conns[0].RemotePeer()) != id {
			log.Fatal("router mesh connection identity mismatch")
		}
		directions := make(map[network.Direction]bool)
		for _, stream := range conns[0].GetStreams() {
			if stream.Protocol() == mesh {
				directions[stream.Stat().Direction] = true
			}
		}
		if !directions[network.DirInbound] || !directions[network.DirOutbound] {
			log.Fatal("expected both mesh streams on the same connection")
		}
		fmt.Println("router", mesh, 1, "GRAFT")
		for i, file := range files {
			topic := topics[i%len(topics)]
			if err := topic.Publish(ctx, meshData(file)); err != nil {
				log.Fatal(err)
			}
		}
		// Keep the subscription alive through publication and peer shutdown.
		<-ctx.Done()
	}()
}

func (r *requests) meshHandler(names, files []string, fault string) network.StreamHandler {
	// One subscription RPC, then one ControlMessage with all GRAFTs in order.
	var subRecord, control []byte
	for _, name := range names {
		topic := []byte(name)
		subRecord = append(subRecord, field(1, append([]byte{8, 1}, field(2, topic)...))...)
		control = append(control, field(3, field(1, topic))...)
	}
	sub := protowire.AppendBytes(nil, subRecord)
	graft := frame(3, control)
	// The SSZ object carries its own signature. The surrounding
	// StrictNoSign message has only raw Snappy data and the topic.
	// Apply a requested fault to the last publication on the existing stream.
	var packets [][]byte
	for i, file := range files[:len(files)-1] {
		topic := []byte(names[i%len(names)])
		data := field(2, meshData(file))
		packets = append(packets, frame(2, append(data, field(4, topic)...)))
	}
	// Each pair ends with an aggregate or an execution payload envelope.
	topic := []byte(names[len(names)-1])
	data := field(2, meshData(files[len(files)-1]))
	var prefix []byte
	switch fault {
	case "":
	case "premature":
		if len(files) != 1 {
			log.Fatal("premature publication requires one file")
		}
	case "topic":
		if len(names) == 2 {
			// Valid subscription and digest, wrong topic for the next event.
			topic = []byte(names[0])
		} else if strings.HasSuffix(names[0], "/execution_payload/ssz_snappy") {
			topic = []byte(strings.Replace(names[0], "/execution_payload/", "/beacon_block/", 1))
		} else {
			copy(topic[len("/eth2/"):], "00000000")
		}
	case "from":
		data = append(data, field(1, nil)...)
	case "prune":
		// A PRUNE with 60 seconds of backoff immediately precedes the publish.
		prefix = frame(3, field(4, append(field(1, topic), 24, 60)))
	default:
		log.Fatal("unsupported mesh fault")
	}
	body := field(2, append(data, field(4, topic)...))
	if fault == "premature" {
		// Both records share one RPC regardless of mux frame boundaries.
		body = append(subRecord, body...)
	}
	packets = append(packets, append(prefix, protowire.AppendBytes(nil, body)...))
	return func(reader network.Stream) {
		defer reader.Close()
		n, serial, first := r.accept(reader, mesh)
		if n != 2 || first || serial != 1 {
			log.Fatal("mesh stream must reuse the Status connection")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		if reader.SetDeadline(deadline) != nil {
			log.Fatal("cannot set mesh deadline")
		}
		expect := func(label string, want []byte) {
			got := make([]byte, len(want))
			if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, want) {
				log.Fatalf("expected mesh %s, received %x: %v", label, got, err)
			}
		}
		expect("subscription", sub)
		writer := openStream(ctx, reader.Conn(), mesh)
		defer writer.Close()
		send := func(packet []byte) {
			// Split even a multi-byte frame length across mux writes.
			for _, part := range [][]byte{packet[:1], packet[1:]} {
				if n, err := writer.Write(part); err != nil || n != len(part) {
					log.Fatalf("sending mesh fragment: %v", err)
				}
			}
		}
		if fault == "premature" {
			fmt.Println(n, mesh, serial, "PREMATURE")
		} else {
			send(sub)
			expect("GRAFT", graft)
			fmt.Println(n, mesh, serial, "GRAFT")
		}
		for _, packet := range packets {
			send(packet)
		}
		// Leave both streams open until the requester consumes all publications.
		// A FIN on the subscription stream could otherwise race the publish.
		var one [1]byte
		if n, _ := reader.Read(one[:]); n != 0 {
			log.Fatal("unexpected subscription traffic after GRAFT")
		}
	}
}

func main() {
	const usage = "libp2p-native ARCHIVE_SOCKET FORK_ID_HEX [--request-hashes] [--mplex | --both] [--ipv6] [--custody-groups COUNT] [--reciprocal [--announce-topics]] [--empty-status | --partial-status] [--no-finality | --reset-finality | --partial-finality] [--reset-range | --goodbye-range | --partial-range] [--mesh FILE ... [--mesh-aggregate | --mesh-envelope] [--router | --mesh-fault topic|from|prune|premature] | --mesh-pair (--mesh BLOCK --mesh AGGREGATE | --mesh-envelope --mesh BLOCK --mesh ENVELOPE ...) [--router | --mesh-fault topic|from|prune]]"
	if len(os.Args) < 3 {
		log.Fatal(usage)
	}
	flags := map[string]bool{"--request-hashes": false, "--mplex": false, "--both": false,
		"--empty-status": false, "--partial-status": false,
		"--reset-range": false, "--goodbye-range": false, "--partial-range": false, "--announce-topics": false,
		"--ipv6": false, "--reciprocal": false, "--mesh": false, "--mesh-aggregate": false,
		"--mesh-pair": false, "--mesh-envelope": false, "--mesh-fault": false, "--router": false,
		"--custody-groups": false, "--no-finality": false, "--reset-finality": false, "--partial-finality": false}
	values := make(map[string]string)
	var files []string
	for args := os.Args[3:]; len(args) > 0; args = args[1:] {
		arg := args[0]
		if seen, known := flags[arg]; !known || seen && arg != "--mesh" {
			log.Fatal(usage)
		}
		flags[arg] = true
		if arg == "--mesh" || arg == "--mesh-fault" || arg == "--custody-groups" {
			if len(args) < 2 || args[1] == "" || strings.HasPrefix(args[1], "--") {
				log.Fatal(usage)
			}
			if arg == "--mesh" {
				if len(files) >= 32 {
					log.Fatal(usage)
				}
				files = append(files, args[1])
			} else {
				values[arg] = args[1]
			}
			args = args[1:]
		}
	}
	var custody uint64
	if flags["--custody-groups"] {
		count, err := strconv.ParseUint(values["--custody-groups"], 10, 8)
		if err != nil || count < 1 || count > 128 {
			log.Fatal(usage)
		}
		custody = count
	}
	interrupt := flags["--goodbye-range"] || flags["--partial-range"]
	interruptStatus := flags["--empty-status"] || flags["--partial-status"]
	resetProof := flags["--reset-finality"] || flags["--partial-finality"]
	if flags["--mplex"] && flags["--both"] ||
		flags["--empty-status"] && flags["--partial-status"] ||
		(flags["--mesh-fault"] || flags["--mesh-aggregate"] || flags["--mesh-envelope"]) && !flags["--mesh"] ||
		flags["--mesh-aggregate"] && (flags["--mesh-pair"] || flags["--mesh-envelope"]) ||
		flags["--mesh-pair"] && (len(files) < 2 || len(files)%2 != 0 ||
			!flags["--mesh-envelope"] && len(files) != 2 || values["--mesh-fault"] == "premature") ||
		resetProof && flags["--no-finality"] || flags["--reset-finality"] && flags["--partial-finality"] ||
		interrupt && flags["--reset-range"] || flags["--goodbye-range"] && flags["--partial-range"] ||
		flags["--announce-topics"] && (!flags["--reciprocal"] || flags["--mesh"]) ||
		flags["--router"] && (!flags["--mesh"] || flags["--mesh-fault"]) {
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
	options := []libp2p.Option{libp2p.Identity(identity), libp2p.ListenAddrStrings(localTCP + "0"),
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
	r := &requests{serials: make(map[string]int), local: localTCP, muxer: expected,
		reciprocal: flags["--reciprocal"]}
	if flags["--announce-topics"] {
		r.topicDigest = fork[:4]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if flags["--mesh"] {
		topic := func(kind string) string {
			return fmt.Sprintf("/eth2/%x/%s/ssz_snappy", fork[:4], kind)
		}
		names := []string{topic("beacon_block")}
		other := "beacon_aggregate_and_proof"
		if flags["--mesh-envelope"] {
			other = "execution_payload"
		}
		if flags["--mesh-pair"] {
			names = append(names, topic(other))
		} else if flags["--mesh-aggregate"] || flags["--mesh-envelope"] {
			names[0] = topic(other)
		}
		if flags["--router"] {
			runRouter(ctx, server, names, files)
		} else {
			server.SetStreamHandler(mesh, r.meshHandler(names, files, values["--mesh-fault"]))
		}
	}
	for _, name := range []string{"status/1", "status/2", "beacon_blocks_by_range/2", "beacon_blocks_by_root/2",
		"beacon_blocks_by_head/1", "data_column_sidecars_by_root/1", "data_column_sidecars_by_range/1",
		"execution_payload_envelopes_by_range/1", "execution_payload_envelopes_by_root/1",
		"light_client_bootstrap/1", "light_client_updates_by_range/1",
		"light_client_finality_update/1", "light_client_optimistic_update/1"} {
		if flags["--no-finality"] && name == "light_client_finality_update/1" {
			continue
		}
		method := protocol.ID(req + name + codec)
		server.SetStreamHandler(method, func(stream network.Stream) {
			if interruptStatus && (method == status1 || method == status2) {
				defer stream.Close()
				n, serial, first := r.accept(stream, method)
				if !first || stream.SetDeadline(time.Now().Add(15*time.Second)) != nil {
					log.Fatal("expected initial Status")
				}
				bounded(stream, 1+snappy.MaxEncodedLen(92), method)
				fmt.Println(n, method, serial)
				// Use the same clean FIN in both cases. Only the success
				// byte distinguishes a truncated reply from a silent peer.
				if flags["--partial-status"] {
					if n, err := stream.Write([]byte{0}); err != nil || n != 1 {
						log.Fatal("cannot write partial Status response")
					}
				}
				return
			}
			if resetProof && method == req+"light_client_finality_update/1"+codec {
				n, serial, first := r.accept(stream, method)
				if first || stream.SetDeadline(time.Now().Add(15*time.Second)) != nil {
					log.Fatal("expected finality request on the Status connection")
				}
				bounded(stream, 0, method)
				fmt.Println(n, method, serial)
				if flags["--partial-finality"] {
					// Send only the success byte. Require a round trip on the
					// same mux before resetting, without relying on sleeps.
					if n, err := stream.Write([]byte{0}); err != nil || n != 1 {
						log.Fatal("cannot write partial finality response")
					}
					ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					challenge := bytes.Repeat([]byte{42}, 32)
					if !bytes.Equal(roundTrip(ctx, stream.Conn(), echo, challenge, 32), challenge) {
						log.Fatal("missing ping after partial finality response")
					}
				}
				if err := stream.Reset(); err != nil {
					log.Fatalf("reset finality: %v", err)
				}
				return
			}
			if (interrupt || flags["--reset-range"]) && method == req+"beacon_blocks_by_range/2"+codec {
				n, serial, _ := r.accept(stream, method)
				bounded(stream, 128, method)
				fmt.Println(n, method, serial)
				if interrupt {
					defer stream.Close()
					if flags["--partial-range"] {
						if _, err := stream.Write([]byte{0}); err != nil {
							log.Fatalf("partial response: %v", err)
						}
					}
					var query bytes.Buffer
					query.WriteByte(8)
					w := snappy.NewBufferedWriter(&query)
					if _, err := w.Write(make([]byte, 8)); err != nil || w.Close() != nil {
						log.Fatal("cannot encode Goodbye")
					}
					ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					const goodbye = req + "goodbye/1" + codec
					reply := roundTrip(ctx, stream.Conn(), goodbye, query.Bytes(), 128)
					if len(reply) < 2 || reply[0] != 0 || !bytes.Equal(decodeControl(goodbye, reply[1:], 8), make([]byte, 8)) {
						log.Fatal("wrong Goodbye response")
					}
					return
				}
				if err := stream.Reset(); err != nil {
					log.Fatalf("reset range: %v", err)
				}
				return
			}
			r.forward(stream, method, os.Args[1], trace)
		})
	}
	ready := []any{"ready", server.ID(), signedRecord(key, uint16(port), fork, ipv6, custody),
		signedRecord(wrong, uint16(port), fork, ipv6, custody)}
	if custody != 0 {
		// Expose the discovery ID for an independent DAS assignment check.
		id := enode.PubkeyToIDV4(&key.PublicKey)
		ready = append(ready, hex.EncodeToString(id[:]))
	}
	fmt.Println(ready...)
	<-ctx.Done()
}
