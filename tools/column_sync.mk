all: $(BUILD)/column-sync
COLUMN_SYNC_OBJECTS := $(addprefix $(BUILD)/src/,node.o kzg.o ckzg.o build_columns.o recover_columns.o proof.o wire.o reqresp.o column_responder.o column_sync.o)
$(BUILD)/column-sync: $(BASE) $(EXECUTION) $(COLUMN_SYNC_OBJECTS) $(BUILD)/src/column_sync_main.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
