# Only recheck checkout pins when the dependency rules or fetch helper change.
.deps/blst.ready: tools/dependency.sh tools/dependencies.mk
	$< $(BLST) https://github.com/supranational/blst.git e7f90de551e8df682f3cc99067d204d8b90d27ad
	touch $@

.deps/hashtree.ready: tools/dependency.sh tools/dependencies.mk
	$< $(TREE) https://github.com/OffchainLabs/hashtree.git 76c54d6dcf3596c03788ea5bc0ef030e9f1b43f4
	touch $@

.deps/ethash.ready: tools/dependency.sh tools/dependencies.mk
	$< .deps/ethash https://github.com/chfast/ethash.git 17e80309ceb592b9b5175b831549a1cc160d1a08
	touch $@

.deps/kzg.ready: tools/dependency.sh tools/dependencies.mk
	$< .deps/c-kzg https://github.com/ethereum/c-kzg-4844.git e125905e5e01186e6ccb7a0ced4845bf7eddbcfe
	echo "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7  .deps/c-kzg/src/trusted_setup.txt" | shasum -a 256 -c -
	touch $@

.deps/yaml.ready: tools/dependency.sh tools/dependencies.mk
	$< .deps/yaml https://github.com/yaml/libyaml.git 2c891fc7a770e8ba2fec34fc6b545c672beb37e6
	touch $@
