$(BUILD)/izar-proposal-test: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o izar_pool.o izar_proposal.o) $(BUILD)/tests/izar_proposal.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-izar-proposal
IZAR_PROPOSAL_CAPTURE ?= $(BUILD)/orb-devnet-1
test-izar-proposal: $(BUILD)/izar-proposal-test
	python3 -B tests/izar_proposal.py $< --cache $(IZAR_PROPOSAL_CAPTURE)

.PHONY: test-izar-proposal-vectors
IZAR_PROPOSAL_VECTORS ?= ../eth-cl-refs/vectors/tests
test-izar-proposal-vectors: $(BUILD)/izar-proposal-test
	python3 -B tests/izar_proposal.py $< --vectors $(IZAR_PROPOSAL_VECTORS)
