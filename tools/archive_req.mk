# Offline responder for one explicitly selected chain of archive ranges.
ARCHIVE_REQ_OBJS := $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o proof.o wire.o reqresp.o archive_req.o)
all: $(BUILD)/archive-req
$(BUILD)/archive-req: $(ARCHIVE_REQ_OBJS) $(BUILD)/src/archive_req_main.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/archive-req-test: $(ARCHIVE_REQ_OBJS) $(BUILD)/tests/archive_req.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

# Check pre-checkpoint payloads from their canonical child and a later registry.
BACKFILL_OBJS := $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o backfill.o)
all: $(BUILD)/backfill
$(BUILD)/backfill: $(BACKFILL_OBJS) $(BUILD)/src/backfill_main.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/backfill-test: $(BACKFILL_OBJS) $(BUILD)/tests/backfill.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
