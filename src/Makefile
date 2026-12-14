PY ?= python3
.PHONY: install test sampler sampler-arm64 clean

install:            ## install python dependencies
	$(PY) -m pip install -r requirements.txt

test:               ## run all automated tests (no FVP needed)
	$(PY) -m pytest -v tests

sampler:            ## build the gap sampler for this machine (for testing)
	cc -O2 -Wall -Wextra -o realm/gap_sampler realm/gap_sampler.c

sampler-arm64:      ## cross-build a static aarch64 binary for the Realm guest
	aarch64-linux-gnu-gcc -O2 -static -o realm/gap_sampler_arm64 realm/gap_sampler.c

clean:
	rm -rf realm/gap_sampler realm/gap_sampler_arm64 .pytest_cache tests/__pycache__ hostcheck/__pycache__ realm/__pycache__
