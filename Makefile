PY ?= python3
VENV := .venv
RUN := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
JAVA_HOME ?= /usr/lib/jvm/java-17-openjdk
export JAVA_HOME

.PHONY: setup token server serve-lan worker scan sample test export-json export-csv agent-apk agent-clean clean

setup:
	$(PY) -m venv $(VENV)
	$(PIP) install -r requirements.txt

token:
	$(RUN) -c "from core.auth import token; print(token())"

# All processes are foreground: no systemd, no Docker.
server:
	$(RUN) -m scripts.server

# Only on a trusted network: bearer-token auth still applies, but traffic is plaintext.
serve-lan:
	REDTEAM_LAB_HOST=0.0.0.0 $(RUN) -m scripts.server

worker:
	$(RUN) -m plugins.scannerplug.worker

scan:
	$(RUN) -m plugins.scannerplug.tui

sample:
	$(RUN) -m scripts.sample_scan

test:
	$(RUN) -m unittest discover -s tests -v

export-json:
	$(RUN) -m core.export --format json --out findings.json

export-csv:
	$(RUN) -m core.export --format csv --out findings.csv

agent-apk:
	cd android-agent && ./gradlew --offline assembleRelease assembleDebug --no-daemon
	cp android-agent/app/build/outputs/apk/release/app-release.apk /sdcard/Download/redteam-agent-release.apk
	cp android-agent/app/build/outputs/apk/debug/app-debug.apk /sdcard/Download/redteam-agent-debug.apk

agent-clean:
	cd android-agent && ./gradlew --offline clean --no-daemon

clean:
	rm -rf data findings.json findings.csv __pycache__ */__pycache__
