.PHONY: build release release-vm install install-vm test lint fmt man clean

build:
	cargo build

release:
	cargo build --release

release-vm:
	cargo build --release --features vm

install:
	cargo install --path insilo
	cargo install --path insilo-gate

install-vm:
	cargo install --path insilo --features vm
	cargo install --path insilo-gate

test:
	cargo test

lint:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

man:
	cargo run --bin insilo-mangen -- man

completions:
	@mkdir -p completions
	cargo run --bin insilo -- completions bash > completions/insilo.bash
	cargo run --bin insilo -- completions zsh > completions/_insilo
	cargo run --bin insilo -- completions fish > completions/insilo.fish

clean:
	cargo clean
	rm -rf man/ completions/

ci: fmt-check lint test
