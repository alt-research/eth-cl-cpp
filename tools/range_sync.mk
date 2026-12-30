# Native range sync. The archive responder supplies the local test peer.
$(BUILD)/range-sync-test: $(BASE) $(EXECUTION) $(COLUMN_VERIFICATION) $(addprefix $(BUILD)/src/,node.o proof.o light.o wire.o reqresp.o archive_req.o range_sync.o) $(BUILD)/tests/range_sync.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
