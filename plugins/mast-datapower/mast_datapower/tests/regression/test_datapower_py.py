# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
import mast_datapower.datapower
import unittest
from unittest import mock


mock_response = mast_datapower.datapower.DPResponse("""
<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://schemas.xmlsoap.org/soap/envelope/">
    <env:Body>
        <dp:response xmlns:dp="http://www.datapower.com/schemas/management">
            <dp:timestamp>2016-05-03T13:29:55-04:00</dp:timestamp>
            <dp:file name="logtemp://default-log-xml.0"/>
        </dp:response>
    </env:Body>
</env:Envelope>
""")

class TestForRegressionInGetFile(unittest.TestCase):
    
    # patch.object, because the name mast_datapower.datapower.DataPower
    # is both the class and its module, and unittest.mock.patch imports
    # the module.
    @mock.patch.object(mast_datapower.datapower.DataPower, "send_request",
                       return_value=mock_response)
    def test_getfile_will_create_empty_file_when_file_node_is_empty(
            self,
            send_request_mock):
        dp = mast_datapower.datapower.DataPower("test", "user:pass")
        result = dp.getfile("default", "logtemp:///default-log.xml.0")
        self.assertEqual("", result.decode())
