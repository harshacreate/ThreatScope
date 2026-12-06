import pytest
from threatscope.benchmark import run

@pytest.mark.parametrize("seeds", [0, -1, True, 1.5])
def test_benchmark_rejects_invalid_run_count(seeds):
    with pytest.raises(ValueError, match="positive integer"):
        run(seeds)

def test_benchmark_records_exact_seed_range():
    result = run(2)
    assert result["seed_values"] == [1, 2]
