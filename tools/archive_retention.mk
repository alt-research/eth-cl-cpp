# Include after tools/archive_req.mk. The planner has no network dependency.
all: $(BUILD)/archive-retention
$(BUILD)/archive-retention: $(ARCHIVE_REQ_OBJS) $(COLUMN_VERIFICATION) $(BUILD)/src/archive_retention.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-archive-retention
ARCHIVE_RETENTION_REFS ?= ../eth-cl-refs
ARCHIVE_RETENTION_ORB ?=
test-archive-retention: $(BUILD)/archive-retention $(BUILD)/beacon
	python3 -B tests/archive_retention.py "$(BUILD)" "$(ARCHIVE_RETENTION_REFS)/devnet" $(if $(ARCHIVE_RETENTION_ORB),--orb "$(ARCHIVE_RETENTION_ORB)")
