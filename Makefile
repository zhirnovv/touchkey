.PHONY: test install
touchkey: main.swift input.h
	xcrun swiftc -O -import-objc-header input.h main.swift -o touchkey

test: touchkey
	/bin/sh test.sh

install: touchkey
	mkdir -p "$(HOME)/.local/bin"
	install -m 700 touchkey "$(HOME)/.local/bin/touchkey"
