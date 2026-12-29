// SPDX-License-Identifier: GPL-3.0-only
// Build this file with -tags=minimal in the pinned Prysm module. The socket
// serves the Fulu light_client_data_collection fixture from range_light.py.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/OffchainLabs/methodical-ssz/ssz"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/p2p/encoder"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/p2p/types"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	ms "github.com/multiformats/go-multistream"
)

type object interface {
	ssz.Marshaler
	ssz.Unmarshaler
}

type reply struct {
	context [4]byte
	value   object
	digest  [sha256.Size]byte
}

// Prysm calls UnmarshalSSZ with exactly the decompressed SSZ payload. Compare
// the generated writer's bytes before releasing that buffer.
func (r *reply) UnmarshalSSZ(raw []byte) error {
	r.digest = sha256.Sum256(raw)
	if err := r.value.UnmarshalSSZ(raw); err != nil {
		return err
	}
	encoded, err := r.value.MarshalSSZ()
	if err != nil {
		return err
	}
	if !bytes.Equal(encoded, raw) || sha256.Sum256(encoded) != r.digest {
		return fmt.Errorf("Prysm SSZ round trip changed %T", r.value)
	}
	return nil
}

// Bound the test peer to the small, minimal-preset response objects.
func (*reply) MaxSizeSSZ() int { return 64 << 10 }

var codec encoder.SszNetworkEncoder

func query(path, method string, request ssz.Marshaler, replies []reply) error {
	deadline := time.Now().Add(10 * time.Second)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("unix", path)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	protocol := "/eth2/beacon_chain/req/light_client_" + method + "/1" + codec.ProtocolSuffix()
	if err := ms.SelectProtoOrFail(protocol, conn); err != nil {
		return err
	}
	if request != nil {
		if _, err := codec.EncodeWithMaxLength(conn, request); err != nil {
			return err
		}
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	for i := range replies {
		var prefix [5]byte
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			return fmt.Errorf("reply %d prefix: %w", i, err)
		}
		if prefix[0] != 0 || !bytes.Equal(prefix[1:], replies[i].context[:]) {
			return fmt.Errorf("reply %d unexpected status or context %x", i, prefix)
		}
		if err := codec.DecodeWithMaxLength(conn, &replies[i]); err != nil {
			return fmt.Errorf("reply %d: %w", i, err)
		}
	}
	var extra [1]byte
	if n, err := io.ReadFull(conn, extra[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("expected EOF after %d replies, read %d bytes (%v)", len(replies), n, err)
	}
	return nil
}

func exportChunk(path string, r *reply) error {
	var frame bytes.Buffer
	frame.WriteByte(0)
	frame.Write(r.context[:])
	if _, err := codec.EncodeWithMaxLength(&frame, r.value); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := frame.WriteTo(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 && len(os.Args) != 4 {
		log.Fatal("usage: prysm-light SOCKET 0xBOOTSTRAP_ROOT [OUTPUT_DIR]")
	}
	var root types.LightClientBootstrapReq
	text, ok := strings.CutPrefix(os.Args[2], "0x")
	if !ok || len(text) != 2*len(root) {
		log.Fatal("expected a 0x-prefixed 32-byte bootstrap root")
	}
	if _, err := hex.Decode(root[:], []byte(text)); err != nil {
		log.Fatal(err)
	}

	// Fulu has two fork digests in this fixture. It uses the Electra
	// committee and finality branches and the Deneb optimistic schema.
	early := [4]byte{0xa3, 0x87, 0x45, 0x6f}
	late := [4]byte{0xbf, 0x07, 0x8a, 0x80}
	boot := new(ethpb.LightClientBootstrapElectra)
	replies := []reply{
		{context: late, value: boot},
		{context: early, value: new(ethpb.LightClientUpdateElectra)},
		{context: late, value: new(ethpb.LightClientUpdateElectra)},
		{context: late, value: new(ethpb.LightClientFinalityUpdateElectra)},
		{context: late, value: new(ethpb.LightClientOptimisticUpdateDeneb)},
	}
	get := func(method string, request ssz.Marshaler, expected []reply) {
		if err := query(os.Args[1], method, request, expected); err != nil {
			log.Fatalf("%s: %v", method, err)
		}
	}
	get("bootstrap", &root, replies[:1])
	if boot.GetHeader().GetBeacon().GetSlot() != 72 {
		log.Fatal("wrong bootstrap slot")
	}
	blockRoot, err := boot.Header.Beacon.HashTreeRoot()
	if err != nil || !bytes.Equal(blockRoot[:], root[:]) {
		log.Fatalf("bootstrap header differs from requested root (%v)", err)
	}
	get("updates_by_range", &ethpb.LightClientUpdatesByRangeRequest{StartPeriod: 0, Count: 128}, replies[1:3])
	get("finality_update", nil, replies[3:4])
	get("optimistic_update", nil, replies[4:])
	if len(os.Args) == 4 {
		for i := range replies {
			path := filepath.Join(os.Args[3], fmt.Sprintf("%d.ssz_snappy", i))
			if err := exportChunk(path, &replies[i]); err != nil {
				log.Fatal(err)
			}
		}
	}
	for i := range replies {
		fmt.Printf("%x\n", replies[i].digest)
	}
}
