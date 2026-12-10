# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Tests for the history of a job (mast.jobs.transcript) and what is
redacted in it in any job (mast.jobs.secrets.scrub_text)."""
import unittest

from mast.jobs import transcript
from mast.jobs.secrets import scrub_text


class TestScrubText(unittest.TestCase):

    def test_what_looks_like_a_secret(self):
        for text, kept, gone in (
                ("<Password>hunter2</Password><UserName>bob</UserName>",
                 "<UserName>bob</UserName>", "hunter2"),
                ("<man:old-password>old1</man:old-password>",
                 "<man:old-password>(redacted)", "old1"),
                ('<x passphrase="pp1" name="n"/>', 'name="n"', "pp1"),
                ('<x password="don\'t-leak" name="n"/>', 'name="n"',
                 "leak"),
                ("<x password='say \"hi\"'/>", "password=", "hi"),
                ("<dp:file name='a'>QUJDRA==</dp:file>",
                 "(the contents of a file, not kept)", "QUJDRA=="),
                ("<man:input-file>UEsDBA==</man:input-file>",
                 "(the contents of a file, not kept)", "UEsDBA=="),
                ("-----BEGIN PRIVATE KEY-----\nMIIabc\n"
                 "-----END PRIVATE KEY-----",
                 "-----BEGIN PRIVATE KEY----- (redacted)", "MIIabc"),
                ("bob:$6$saltsalt$abcdefghij:19000::", "bob:(a password hash)",
                 "saltsalt"),
                ("password=abc123 user=bob", "user=bob", "abc123"),
                ("token: t0k3n", "token: (redacted)", "t0k3n"),
                ('{"apiKey": "k-123", "user": "bob"}', '"user": "bob"',
                 "k-123"),
                ('{"client_secret": "c\\"s"}', '"client_secret": '
                 '"(redacted)"', 'c\\"s'),
                ("<x:AccessToken>at-9</x:AccessToken>",
                 "<x:AccessToken>(redacted)", "at-9"),
                ("Authorization: Bearer eyJabc\nHost: dp1",
                 "Host: dp1", "eyJabc"),
                ("x-api-key=abc987 y=1", "y=1", "abc987")):
            with self.subTest(text=text):
                found = scrub_text(text)
                self.assertIn(kept, found)
                self.assertNotIn(gone, found)

    def test_text_without_secrets_stays(self):
        text = "<dp:status><Version>IDG.10.6</Version></dp:status>"
        self.assertEqual(scrub_text(text), text)
        self.assertEqual(scrub_text(""), "")


class TestTranscript(unittest.TestCase):

    def test_outside_a_job_nothing_is_kept(self):
        transcript.add("dp1", "SOMA", "x", [("request", "y")])

    def test_parts(self):
        with transcript.collecting() as kept:
            transcript.add("web1", "SSH", "cat a", [
                ("stdin", None), ("stdout", b""),
                ("stderr", "x" * (transcript.MAX_PART + 5)),
                ("secret", transcript.hidden(b"abc", "a password"))])
        [entry] = kept
        self.assertIn("web1 SSH (cat a)", entry)
        self.assertIn("stdin: (none)", entry)
        self.assertIn("stdout: (empty)", entry)
        self.assertIn("(... 5 more characters, not kept)", entry)
        self.assertIn("secret: (3 bytes: a password, not kept)", entry)

    def test_the_history(self):
        error = "Traceback (most recent call last):\nValueError: no"
        self.assertEqual(transcript.history([]), transcript.NOTHING)
        self.assertEqual(transcript.history([], "older"), "older")
        self.assertEqual(transcript.history(["a\n"], "older"), "a\n")
        self.assertEqual(transcript.history(["a\n"], error),
                         "a\n\nThe error that ended the job:\n" + error)
        self.assertEqual(transcript.history([], error),
                         transcript.NOTHING +
                         "\nThe error that ended the job:\n" + error)

    def test_the_secrets_of_the_job_go_before_the_cut(self):
        secret = "s3cr3t-value"
        text = "x" * (transcript.MAX_PART - 4) + secret
        with transcript.collecting(
                lambda t: t.replace(secret, "********")) as kept:
            transcript.add("dp1", "SOMA", "get " + secret,
                           [("response", text)])
        [entry] = kept
        self.assertNotIn("s3cr", entry)
        self.assertIn("get ********", entry)
