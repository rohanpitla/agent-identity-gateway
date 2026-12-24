.PHONY: install up bootstrap test unit demo down lint

up:
	mkdir -p .run/audit && chmod 777 .run/audit
	docker compose up -d --wait

bootstrap:
	python scripts/bootstrap.py

install:
	pip install -e ".[operator]" -e "demo[dev]"

unit:
	pytest -q tests/test_unit.py tests/package

test:
	pytest -q

demo:
	python demo/attack.py

lint:
	ruff check .
	ruff format --check .

down:
	docker compose down -v
	rm -rf .run
