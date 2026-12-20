"""The whole objectstore test suite again, over the evloop backend.

tests/run_tests.sh builds and runs it when OBJECTSTORE_EVLOOP_DEPS names a
directory with an evloop checkout (see tools/fetch_evloop.sh), the same way
it runs the suite over the requests backend: a generated main imports each
`def test_*` of tests/objectstore_test.mojo by name, calls `before_tests`
below, runs them, and the script checks how many ran.
"""

from std.os import getenv

import objectstore_evloop
from objectstore.http import HttpClient, backend_name


def before_tests() raises:
    """Switches to the evloop backend, before any test runs."""
    objectstore_evloop.install()
    print("== HTTP backend:", backend_name())
    # The libcurl run already counted its /flaky/ attempts on this server.
    var base = getenv("OBJECTSTORE_TEST_HTTP", "")
    if base != "":
        _ = HttpClient().get(base + "/attempts/reset")
