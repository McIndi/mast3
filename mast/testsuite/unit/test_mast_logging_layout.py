"""Where the logs of a run of MAST go."""
import os
import tempfile
import unittest
import uuid
from unittest import mock

import mast.logging as mast_logging


class TestLayout(unittest.TestCase):

    def test_a_folder_for_each_day_not_for_each_run(self):
        # A review found a folder in var/log for every run of the
        # command line
        home = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, home, True)
        with mock.patch.object(mast_logging, "mast_home", home):
            name = "mast.test-layout-" + uuid.uuid4().hex
            logger = mast_logging.make_logger(name)
            self.addCleanup(lambda: [h.close() for h in logger.handlers])
            path = logger.handlers[0].baseFilename
        day = mast_logging.t.timestamp[:8]
        self.assertEqual(os.path.basename(os.path.dirname(path)), day)
        self.assertEqual(os.path.basename(path), "{}-{}-{}.log".format(
            name, mast_logging.t.timestamp, os.getpid()))
        self.assertTrue(path.startswith(os.path.join(home, "var", "log")))


if __name__ == "__main__":
    unittest.main()
