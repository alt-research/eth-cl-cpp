# Native range sync over local stream sockets, with optional Engine API checks.
all: $(BUILD)/range-sync
$(BUILD)/range-sync: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o proof.o wire.o reqresp.o archive_req.o range_sync.o network.o range_main.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(NET_LIBS) -o $@
