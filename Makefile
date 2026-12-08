PYTHON ?= python3
SWIFTC ?= swiftc

.PHONY: build test lint clean

build: bin/AgentSecrets

bin/AgentSecrets: src/AgentSecrets.swift
	@mkdir -p bin
	$(SWIFTC) -O src/AgentSecrets.swift -o bin/AgentSecrets
	@chmod 755 bin/AgentSecrets

test:
	$(PYTHON) -m unittest discover -s tests -v

lint:
	$(PYTHON) -m py_compile broker.py remote/op-remote tests/test_broker.py tests/test_op_remote.py
	bash -n tunnel.sh scripts/install-mac.sh scripts/install-remote.sh scripts/add-known-host.sh
	sh -n remote/git-ssh-sign

clean:
	rm -f bin/AgentSecrets
	rmdir bin 2>/dev/null || true
	rm -rf __pycache__ tests/__pycache__
