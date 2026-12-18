PYTHON ?= python3

.PHONY: test demo schema check

test:
	$(PYTHON) -m unittest discover -s tests -v

demo:
	$(PYTHON) -m aarts_engine stdio --policy examples/policy.toml < examples/quickstart.jsonl

schema:
	mkdir -p build/schemas
	$(PYTHON) -m aarts_engine schema event > build/schemas/event.schema.json
	$(PYTHON) -m aarts_engine schema verdict > build/schemas/verdict.schema.json

check: test schema demo
	$(PYTHON) -m compileall -q aarts_engine
