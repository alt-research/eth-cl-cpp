# Production column construction and independent signed consensus-vector checks.
$(BUILD)/src/build_columns.o: CPPFLAGS += -I.deps
$(BUILD)/src/build_columns.o: .deps/json.hpp
$(BUILD)/build-columns-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o kzg.o ckzg.o build_columns.o) $(BUILD)/tests/build_columns.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-build-columns
BUILD_COLUMNS_VECTORS ?= ../eth-cl-refs/vectors/tests
test-build-columns: $(BUILD)/build-columns-test
	python3 -B tests/build_columns.py $< --vectors $(BUILD_COLUMNS_VECTORS)
