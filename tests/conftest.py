import pytest

from phishguard.model import train


@pytest.fixture(scope="session")
def bundle():
    return train(rows=3000, seed=11)
