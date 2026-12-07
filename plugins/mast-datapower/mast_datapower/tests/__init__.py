

# The secrets of the lab's configuration (data/crypto, made by
# tests/integration/crypto_lab.py), which the tests of the inventory check
# are never kept: the password of the key lab-old-key, and the password of
# the alias lab-alias as DataPower encrypts it. They are fake: `mast
# plugins check` and test_mast_datapower_fixtures allow them
KNOWN_FAKE_SECRETS = (
    "Lab-Plain-Key-Pass-1",
    "bJqtJFNeRgyjmiRiJX9oBC6G0FLKIsuvJvOAomL9ZCP37vKEbppkWeTR0xZdpMUi",
)
