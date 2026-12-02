# The extension checks of a major upgrade apply to PSP as they are (the
# psp-16-major-upgrade group seeds the same database), so re-export them.
# pytest collects imported test_* functions; fixtures come along with the import.
from ..tests_ppg.test_upgrade_extensions import *  # noqa: F401,F403
