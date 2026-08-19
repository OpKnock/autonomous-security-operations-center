default:
    @just --list

test:
    python -m pytest

lint:
    python -m compileall -q soc

run-dashboard:
    python -m soc.dashboard

demo:
    python -m soc.demo

clean:
    rm -rf .pytest_cache
    rm -rf soc/__pycache__ tests/__pycache__
