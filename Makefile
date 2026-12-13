SHELL := /bin/bash

.PHONY: manifest verify build package package-kexts clean

manifest:
	./tools/update-manifest.py

verify:
	./tools/verify-source.sh

build:
	./tools/build-all.sh

package:
	./tools/package-release.sh

package-kexts:
	bash ./tools/package-kexts.sh

clean:
	rm -rf dist
	rm -rf wifi/core/out
	rm -rf wifi/native/integrated/out
	rm -rf bluetooth/mtbt-0.2.5-source/out
	rm -rf bluetooth/mtbt-rx-candidate-source/out
