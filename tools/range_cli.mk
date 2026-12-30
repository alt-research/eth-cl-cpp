# Local streams and outbound TCP, Noise XX and Yamux for range sync.
$(BUILD)/src/libp2p_noise.o $(BUILD)/tests/libp2p_noise.o: CPPFLAGS += $(NET_INCLUDES)
all: $(BUILD)/range-sync
$(BUILD)/range-sync: $(LIGHT_REQ_OBJS) $(COLUMN_VERIFICATION) $(LIBP2P_OBJS) $(FINALITY_OBJS) $(addprefix $(BUILD)/src/,range_sync.o network.o range_main.o archive_columns.o column_responder.o build_columns.o gossipsub.o topics.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@

# Optional test peer built with Prysm's pinned Go module graph.
PRYSM ?= ../eth-cl-refs/prysm
$(BUILD)/libp2p-native: tests/libp2p_native.go $(PRYSM)/go.mod $(PRYSM)/go.sum
	@mkdir -p $(@D)
	GOWORK=off go build -C "$(PRYSM)" -mod=readonly -o "$(abspath $@)" "$(abspath $<)"

$(BUILD)/libp2p-noise-test: $(BUILD)/src/libp2p_noise.o $(BUILD)/tests/libp2p_noise.o
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/libp2p-yamux-test: $(BUILD)/src/libp2p_yamux.o $(BUILD)/tests/libp2p_yamux.o
	$(CXX) $(LDFLAGS) -pthread $^ -o $@
$(BUILD)/libp2p-mplex-test: $(BUILD)/src/libp2p_mplex.o $(BUILD)/tests/libp2p_mplex.o
	$(CXX) $(LDFLAGS) -pthread $^ -o $@
$(BUILD)/libp2p-control-test: $(BASE) $(addprefix $(BUILD)/src/,proof.o wire.o reqresp.o libp2p_control.o) $(BUILD)/tests/libp2p_control.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-libp2p
test: test-libp2p
test-libp2p: $(BUILD)/libp2p-noise-test $(BUILD)/libp2p-yamux-test $(BUILD)/libp2p-mplex-test $(BUILD)/libp2p-control-test
	$(BUILD)/libp2p-noise-test
	$(BUILD)/libp2p-yamux-test
	$(BUILD)/libp2p-mplex-test
	$(BUILD)/libp2p-control-test

$(BUILD)/libp2p-peer: tests/libp2p_peer.go $(PRYSM)/go.mod $(PRYSM)/go.sum
	@mkdir -p $(@D)
	GOWORK=off go build -C "$(PRYSM)" -mod=readonly -o "$(abspath $@)" "$(abspath $<)"

# The official Fulu data collection case uses the minimal committee size.
PRYSM_GO ?= $(shell awk '$$1 == "go" { print "go" $$2; exit }' "$(PRYSM)/go.mod")
$(BUILD)/prysm-light: tests/prysm_light.go $(PRYSM)/go.mod $(PRYSM)/go.sum
	@mkdir -p $(@D)
	GOWORK=off GOTOOLCHAIN=$(PRYSM_GO) go build -C "$(PRYSM)" -tags=minimal -mod=readonly -o "$(abspath $@)" "$(abspath $<)"
