# Offline duty and selection fixtures from four pinned client repositories.
$(BUILD)/tests/upstream_duties.o: CPPFLAGS += -I.deps
$(BUILD)/tests/upstream_duties.o: .deps/json.hpp
$(BUILD)/upstream-duties: $(BASE) $(BUILD)/tests/upstream_duties.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-upstream-duties
UPSTREAM_DUTIES_REFS ?= ../eth-cl-refs
test-upstream-duties: $(BUILD)/upstream-duties
	python3 -B tests/upstream_duties.py $< $(UPSTREAM_DUTIES_REFS)
