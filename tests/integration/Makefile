.PHONY: test install lint typecheck

install:
	uv sync --group dev

test:
	uv run pytest . -v

test-parallel:
	uv run pytest . -v -n auto

lint:
	uv run ruff check .

typecheck:
	uv run mypy --strict .
