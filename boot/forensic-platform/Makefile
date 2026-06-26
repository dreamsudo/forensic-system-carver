.PHONY: install test lint clean

install:
	pip install -e .[dev]

test:
	pytest tests/ -v

lint:
	ruff check src/ tests/
	black --check src/ tests/
	mypy src/

clean:
	rm -rf .pytest_cache .ruff_cache *.egg-info __pycache__ build/ dist/
