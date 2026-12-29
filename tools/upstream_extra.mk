# Optional offline client vectors from the pinned reference checkouts.
$(BUILD)/upstream-extra: $(BASE) $(BUILD)/tests/upstream_extra.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-upstream-extra
UPSTREAM_EXTRA_REFS ?= ../eth-cl-refs
test-upstream-extra: $(BUILD)/upstream-extra
	python3 -B tests/upstream_extra.py $< $(UPSTREAM_EXTRA_REFS)
