import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from arqs_e2ee import E2EE, InMemoryTestStore, InsecurePlaintextKeys, Limits, ManualClock, SqliteStore  # noqa: E402

CTX = "org.example.test"
T0 = 1_800_000_000_000
VEC = os.path.join(os.path.dirname(__file__), "vectors", "external")


@pytest.fixture
def clock():
    return ManualClock(T0, monotonic_domain="boot-1")


@pytest.fixture
def mk(clock):
    def make(store=None, context=CTX, limits=None):
        return E2EE.initialize(store or InMemoryTestStore(), context, clock=clock, limits=limits)
    return make


def pair(a, b):
    """a initiates, b responds. Returns relationship id."""
    inv = a.create_invitation()
    resp = b.accept_invitation(inv, a.identity_id)
    r = a.complete_pairing(resp, b.identity_id)
    return r.relationship_id


@pytest.fixture
def paired(mk):
    a, b = mk(), mk()
    return a, b, pair(a, b)


@pytest.fixture
def sqlite_path(tmp_path):
    return str(tmp_path / "state.sqlite3")


def open_sqlite(path, create=False):
    return SqliteStore(path, key_protector=InsecurePlaintextKeys(), create=create)
