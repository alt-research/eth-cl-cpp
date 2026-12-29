# Native range sync over local stream sockets, with optional Engine API checks.
all: $(BUILD)/range-sync
$(BUILD)/range-sync: $(LIGHT_REQ_OBJS) $(COLUMN_VERIFICATION) $(addprefix $(BUILD)/src/,range_sync.o network.o range_main.o archive_columns.o column_responder.o build_columns.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@

# Optional test peer built with Prysm's pinned Go module graph.
PRYSM ?= ../eth-cl-refs/prysm
$(BUILD)/libp2p-peer: tests/libp2p_peer.go $(PRYSM)/go.mod $(PRYSM)/go.sum
	@mkdir -p $(@D)
	GOWORK=off go build -C "$(PRYSM)" -mod=readonly -o "$(abspath $@)" "$(abspath $<)"
