# sentinel - everything runs without a radio
PY ?= python3

.PHONY: help selftest test demo lint clean

help:
	@echo "make selftest   # 23 conformance + safety checks"
	@echo "make test       # pytest suite (includes C-library parity if built)"
	@echo "make demo       # run all three synthetic scenarios"
	@echo "make odid-ref   # build the normative C reference harness"

selftest:
	$(PY) -m sentinel.cli selftest

test:
	$(PY) -m pytest tests -q

demo:
	$(PY) -m sentinel.cli sim intruder --out /tmp/sentinel-intruder.jsonl --pipe
	$(PY) -m sentinel.cli sim patrol --out /tmp/sentinel-patrol.jsonl --pipe --allow-id 1596F3D2A1B4C8E0
	$(PY) -m sentinel.cli sim spoof --steps 20 --out /tmp/sentinel-spoof.jsonl --pipe

odid-ref:
	mkdir -p build
	clang -O2 -I/tmp/odid/libopendroneid /tmp/odid/libopendroneid/opendroneid.c \
	      tools/odid_ref.c -o build/odid_ref -lm

clean:
	rm -rf build .pytest_cache **/__pycache__
