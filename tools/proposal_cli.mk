# Offline Izar proposal assembly. No network or signing dependencies.
$(BUILD)/izar-proposal: $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o izar_pool.o izar_proposal.o proposal_main.o) $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-proposal-cli
IZAR_PROPOSAL_CAPTURE ?= $(BUILD)/orb-devnet-1
test-proposal-cli: $(BUILD)/izar-proposal $(BUILD)/beacon
	python3 -B tests/proposal_cli.py $(BUILD)/izar-proposal $(BUILD)/beacon --cache $(IZAR_PROPOSAL_CAPTURE)
all: $(BUILD)/izar-proposal
